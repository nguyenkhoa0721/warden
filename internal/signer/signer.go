package signer

import (
	"bytes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"golang.org/x/crypto/ssh"
	"golang.org/x/time/rate"
	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/command"
	"warden/internal/signer/sshprincipal"
)

const (
	// MaxPayloads is how many commands one approval may carry.
	MaxPayloads = 100

	maxPayloadBytes   = 1 << 20
	maxApprovalBytes  = 4 << 20
	maxAssertionBytes = 16 << 10
	// maxUsed bounds the replay memory. A full memory refuses approvals rather
	// than forgetting one that is still valid.
	maxUsed = 10000

	sshLifetime       = 5 * time.Minute
	sshSkew           = 30 * time.Second
	maxSSHApprovalAge = 10 * time.Minute
)

// Config is what the signer is told at start, never by the hub.
type Config struct {
	Dir       string
	MasterKey []byte
	// RPID is the domain the passkeys belong to, and Origins the exact pages
	// that may ask for an assertion.
	RPID    string
	Origins []string
	Now     func() time.Time
}

// Signer checks approvals and signs what they cover.
type Signer struct {
	dir     string
	aead    cipher.AEAD
	rpID    string
	origins []string
	now     func() time.Time
	lock    *os.File

	approval *command.Signer
	sshCA    ssh.Signer
	public   PublicKeys

	mu         sync.Mutex
	st         *state
	log        *os.File
	ceremonies map[string]ceremony
	failures   *rate.Limiter // wrong codes only
}

// Open loads the state created by Init.
func Open(cfg Config) (*Signer, error) {
	if err := checkOrigins(cfg.RPID, cfg.Origins); err != nil {
		return nil, err
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	aead, err := newAEAD(cfg.MasterKey)
	if err != nil {
		return nil, err
	}
	lk, err := lock(cfg.Dir)
	if err != nil {
		return nil, err
	}
	s := &Signer{
		dir: cfg.Dir, aead: aead, rpID: cfg.RPID, origins: slices.Clone(cfg.Origins), now: cfg.Now, lock: lk,
		ceremonies: map[string]ceremony{},
		failures:   rate.NewLimiter(10, 100),
	}
	if err := s.load(); err != nil {
		lk.Close()
		return nil, err
	}
	return s, nil
}

func (s *Signer) load() (err error) {
	if s.st, err = loadState(s.dir, s.aead); err != nil {
		return err
	}
	approvalKey := ed25519.NewKeyFromSeed(s.st.ApprovalSeed)
	pub := approvalKey.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(pub)
	// The ID differs per hub, so agents can trust two and revoke one.
	if s.approval, err = command.NewSigner("signer-"+hex.EncodeToString(sum[:8]), approvalKey); err != nil {
		return err
	}
	if s.sshCA, err = ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(s.st.SSHSeed)); err != nil {
		return fmt.Errorf("signer: ssh ca key: %w", err)
	}
	s.public = PublicKeys{
		ApprovalKeyID:   s.approval.KeyID(),
		ApprovalKey:     pub,
		SSHCAAuthorized: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.sshCA.PublicKey()))),
	}
	s.log, err = os.OpenFile(filepath.Join(s.dir, logFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("signer: open log: %w", err)
	}
	return nil
}

// Close releases the state directory.
func (s *Signer) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return errors.Join(s.log.Close(), s.lock.Close())
}

// PublicKeys returns the keys to install on agents and servers.
func (s *Signer) PublicKeys() PublicKeys { return s.public }

func checkOrigins(rpID string, origins []string) error {
	if rpID == "" || len(origins) == 0 {
		return errors.New("signer: an RP ID and at least one origin are required")
	}
	for _, o := range origins {
		u, err := url.Parse(o)
		if err != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			return fmt.Errorf("signer: %q is not an origin", o)
		}
		host := u.Hostname()
		local := host == "localhost" || net.ParseIP(host).IsLoopback()
		if u.Scheme != "https" && !(u.Scheme == "http" && local) {
			return fmt.Errorf("signer: origin %q must use https", o)
		}
		if host != rpID && !strings.HasSuffix(host, "."+rpID) {
			return fmt.Errorf("signer: origin %q is outside RP ID %q", o, rpID)
		}
	}
	return nil
}

// update applies f to a copy of the state and keeps the copy only if it is on
// disk. The caller holds mu.
func (s *Signer) update(f func(*state) error) error {
	next := *s.st
	next.Passkeys = slices.Clone(s.st.Passkeys)
	next.Recovery = slices.Clone(s.st.Recovery)
	next.UsedChallenges = maps.Clone(s.st.UsedChallenges)
	if err := f(&next); err != nil {
		return err
	}
	if err := saveState(s.dir, s.aead, &next); err != nil {
		return err
	}
	s.st = &next
	return nil
}

// record appends to the signer's own log, which the hub cannot write.
func (s *Signer) record(action string, who Passkey, items []string) error {
	line, err := json.Marshal(struct {
		At         time.Time `json:"at"`
		Action     string    `json:"action"`
		UserID     string    `json:"user_id"`
		Name       string    `json:"name,omitempty"`
		Credential string    `json:"credential,omitempty"`
		Items      []string  `json:"items"`
	}{s.now().UTC(), action, who.UserID, who.Name, base64.RawURLEncoding.EncodeToString(who.CredentialID), items})
	if err != nil {
		return fmt.Errorf("signer: encode log entry: %w", err)
	}
	if _, err := s.log.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("signer: write log: %w", err)
	}
	if err := s.log.Sync(); err != nil {
		return fmt.Errorf("signer: sync log: %w", err)
	}
	return nil
}

// verify checks an assertion over challenge against the registry, consumes the
// challenge and advances the signature counter in st.
func (s *Signer) verify(st *state, assertion []byte, challenge [32]byte, rememberUntil time.Time) (Passkey, error) {
	var none Passkey
	if len(assertion) == 0 || len(assertion) > maxAssertionBytes {
		return none, ErrAssertion
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(assertion)
	if err != nil {
		return none, ErrAssertion
	}
	i := slices.IndexFunc(st.Passkeys, func(p Passkey) bool { return bytes.Equal(p.CredentialID, parsed.RawID) })
	if i < 0 {
		return none, ErrAssertion
	}
	key := st.Passkeys[i]
	if h := parsed.Response.UserHandle; len(h) > 0 && string(h) != key.UserID {
		return none, ErrAssertion
	}
	// No cross-origin use; user presence and user verification are required.
	if err := parsed.Verify(base64.RawURLEncoding.EncodeToString(challenge[:]), s.rpID, "", s.origins, nil, nil,
		protocol.TopOriginExplicitVerificationMode, false, true, true, key.PublicKey, protocol.SignaturePolicy{}); err != nil {
		return none, ErrAssertion
	}
	data := parsed.Response.AuthenticatorData
	if data.Flags.HasBackupEligible() != key.BackupEligible || (!data.Flags.HasBackupEligible() && data.Flags.HasBackupState()) {
		return none, ErrAssertion
	}
	// Synced passkeys always report zero. Any other counter must advance.
	if (data.Counter != 0 || key.SignCount != 0) && data.Counter <= key.SignCount {
		return none, fmt.Errorf("%w: signature counter went backwards", ErrAssertion)
	}

	id := hex.EncodeToString(challenge[:])
	now := s.now()
	maps.DeleteFunc(st.UsedChallenges, func(_ string, until time.Time) bool { return now.After(until) })
	if _, used := st.UsedChallenges[id]; used {
		return none, ErrReplayed
	}
	if len(st.UsedChallenges) >= maxUsed {
		return none, ErrRateLimited
	}
	st.UsedChallenges[id] = rememberUntil.Add(command.MaxClockSkew)
	key.SignCount = data.Counter
	key.BackupState = data.Flags.HasBackupState()
	st.Passkeys[i] = key
	return key, nil
}

// mayApprove names what an operator may approve, so that a command added later
// is the owner's alone until someone decides otherwise.
func mayApprove(role Role, cmd *wardenv1.Command) bool {
	switch role {
	case RoleOwner:
		return true
	case RoleOperator:
		switch cmd.GetBody().(type) {
		case *wardenv1.Command_ApplyFirewall, *wardenv1.Command_SyncAllowlist,
			*wardenv1.Command_SyncMesh, *wardenv1.Command_SetRelayRole,
			*wardenv1.Command_UnfreezeWorkload, *wardenv1.Command_KillProcess,
			*wardenv1.Command_RestartUnit, *wardenv1.Command_OpenSshTunnel,
			*wardenv1.Command_IsolateServer, *wardenv1.Command_ReleaseIsolation,
			*wardenv1.Command_BlockIsolatedPeer, *wardenv1.Command_ReleaseIsolatedPeer,
			*wardenv1.Command_SetTraps, *wardenv1.Command_SetAppSec,
			*wardenv1.Command_SyncBans, *wardenv1.Command_UpdatePackages,
			*wardenv1.Command_RemoveSshKey, *wardenv1.Command_RemoveJob:
			return true
		}
	}
	return false
}

// parseCommand accepts only a command this signer fully understands and that an
// agent could act on now.
func (s *Signer) parseCommand(payload []byte) (*wardenv1.Command, error) {
	if len(payload) == 0 || len(payload) > maxPayloadBytes {
		return nil, fmt.Errorf("%w: payload size", ErrInvalid)
	}
	cmd := new(wardenv1.Command)
	if err := proto.Unmarshal(payload, cmd); err != nil {
		return nil, fmt.Errorf("%w: not a command", ErrInvalid)
	}
	// Anything this build cannot name, it cannot describe or classify. A
	// non-canonical encoding could hide a second value behind the first.
	canonical, err := proto.MarshalOptions{Deterministic: true}.Marshal(cmd)
	if err != nil || !bytes.Equal(canonical, payload) || hasUnknown(cmd.ProtoReflect()) {
		return nil, fmt.Errorf("%w: command has unknown or non-canonical content", ErrInvalid)
	}
	if command.Kind(cmd) == "" || cmd.GetId() == "" || len(cmd.GetId()) > 128 || cmd.GetServerId() == "" || len(cmd.GetServerId()) > 64 ||
		cmd.GetSequence() == 0 || !cmd.GetIssuedAt().IsValid() || !cmd.GetExpiresAt().IsValid() {
		return nil, fmt.Errorf("%w: command is incomplete", ErrInvalid)
	}
	// Bans are the hub's own work, but only a person's key may make a wide one
	// or lift an approved one.
	if command.ClassOf(cmd) != wardenv1.CommandClass_COMMAND_CLASS_APPROVED && cmd.GetSyncBans() == nil {
		return nil, fmt.Errorf("%w: %s is not a command people approve", ErrInvalid, command.Kind(cmd))
	}
	if lead := cmd.GetAssumeLeadership(); lead != nil && lead.GetTerm() != cmd.GetTerm() {
		return nil, fmt.Errorf("%w: leadership terms differ", ErrInvalid)
	}
	now, issued, expires := s.now(), cmd.GetIssuedAt().AsTime(), cmd.GetExpiresAt().AsTime()
	if !now.Before(expires) || issued.After(now.Add(command.MaxClockSkew)) || !expires.After(issued) || expires.Sub(issued) > command.MaxLifetime {
		return nil, ErrExpired
	}
	if bans := cmd.GetSyncBans(); bans != nil {
		if err := checkBans(bans, now); err != nil {
			return nil, err
		}
	}
	return cmd, nil
}

// Approve signs exactly the given payloads if one assertion, from a passkey
// whose role covers all of them, was made over all of them. It signs all or
// none.
func (s *Signer) Approve(payloads [][]byte, assertion []byte) ([]*wardenv1.SignedCommand, error) {
	if len(payloads) == 0 || len(payloads) > MaxPayloads {
		return nil, fmt.Errorf("%w: 1 to %d commands per approval", ErrInvalid, MaxPayloads)
	}
	total := 0
	for _, p := range payloads {
		total += len(p)
	}
	if total > maxApprovalBytes {
		return nil, fmt.Errorf("%w: approval is too large", ErrInvalid)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	cmds := make([]*wardenv1.Command, len(payloads))
	ids := map[string]bool{}
	var latest time.Time
	for i, p := range payloads {
		cmd, err := s.parseCommand(p)
		if err != nil {
			return nil, err
		}
		if ids[cmd.GetId()] {
			return nil, fmt.Errorf("%w: command ID repeated", ErrInvalid)
		}
		ids[cmd.GetId()] = true
		cmds[i] = cmd
		if e := cmd.GetExpiresAt().AsTime(); e.After(latest) {
			latest = e
		}
	}
	err := s.update(func(st *state) error {
		who, err := s.verify(st, assertion, ApprovalChallenge(payloads), latest)
		if err != nil {
			return err
		}
		items := make([]string, len(cmds))
		for i, cmd := range cmds {
			if !mayApprove(who.Role, cmd) {
				return fmt.Errorf("%w: %s as %s", ErrForbidden, command.Kind(cmd), who.Role)
			}
			items[i] = describe(cmd, payloads[i])
		}
		return s.record("approve", who, items)
	})
	if err != nil {
		return nil, err
	}
	signed := make([]*wardenv1.SignedCommand, len(payloads))
	for i, p := range payloads {
		signed[i] = s.approval.SignPayload(bytes.Clone(p))
	}
	return signed, nil
}

var idPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// IssueSSHCertificate returns a five minute certificate for one user on one
// server, usable only through the loopback tunnel.
func (s *Signer) IssueSSHCertificate(req SSHRequest) (*SSHResult, error) {
	principal, err := sshprincipal.Principal(req.ServerID, req.Principal)
	if err != nil || !idPattern.MatchString(req.TerminalID) {
		return nil, fmt.Errorf("%w: terminal ID, server ID or principal", ErrInvalid)
	}
	if len(req.PublicKey) > 1024 {
		return nil, fmt.Errorf("%w: public key", ErrInvalid)
	}
	pub, err := ssh.ParsePublicKey(req.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: public key", ErrInvalid)
	}
	if t := pub.Type(); t != ssh.KeyAlgoED25519 && t != ssh.KeyAlgoECDSA256 {
		return nil, fmt.Errorf("%w: public key type", ErrInvalid)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	if !now.Before(req.ExpiresAt) || req.ExpiresAt.Sub(now) > maxSSHApprovalAge {
		return nil, ErrExpired
	}
	var tunnel *wardenv1.Command
	if len(req.TunnelPayload) > 0 {
		if tunnel, err = s.parseCommand(req.TunnelPayload); err != nil {
			return nil, err
		}
		if t := tunnel.GetOpenSshTunnel(); t.GetTunnelId() != req.TerminalID || t.GetUser() != req.Principal || tunnel.GetServerId() != req.ServerID {
			return nil, fmt.Errorf("%w: tunnel command is for something else", ErrInvalid)
		}
	}
	cert := &ssh.Certificate{
		Key:             pub,
		CertType:        ssh.UserCert,
		KeyId:           "warden:" + req.TerminalID,
		ValidPrincipals: []string{principal},
		ValidAfter:      uint64(now.Add(-sshSkew).Unix()),
		ValidBefore:     uint64(now.Add(-sshSkew + sshLifetime).Unix()),
		Permissions: ssh.Permissions{
			CriticalOptions: map[string]string{"source-address": "127.0.0.1/32,::1/128"},
			Extensions:      map[string]string{"permit-pty": ""},
		},
	}
	var serial [8]byte
	rand.Read(serial[:])
	cert.Serial = binary.BigEndian.Uint64(serial[:])
	if err := cert.SignCert(rand.Reader, s.sshCA); err != nil {
		return nil, fmt.Errorf("signer: sign certificate: %w", err)
	}
	err = s.update(func(st *state) error {
		until := req.ExpiresAt
		if tunnel != nil && tunnel.GetExpiresAt().AsTime().After(until) {
			until = tunnel.GetExpiresAt().AsTime()
		}
		who, err := s.verify(st, req.Assertion, SSHChallenge(req), until)
		if err != nil {
			return err
		}
		if who.Role != RoleOwner && who.Role != RoleOperator {
			return ErrForbidden
		}
		return s.record("ssh_certificate", who, []string{fmt.Sprintf("terminal %s: user %q on server %s, key %s, serial %d",
			req.TerminalID, req.Principal, req.ServerID, ssh.FingerprintSHA256(pub), cert.Serial)})
	})
	if err != nil {
		return nil, err
	}
	res := &SSHResult{Certificate: ssh.MarshalAuthorizedKey(cert)}
	if tunnel != nil {
		if res.Tunnel, err = proto.Marshal(s.approval.SignPayload(bytes.Clone(req.TunnelPayload))); err != nil {
			return nil, fmt.Errorf("signer: encode tunnel command: %w", err)
		}
	}
	return res, nil
}
