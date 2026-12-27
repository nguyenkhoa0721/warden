package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
	"warden/gen/warden/v1/wardenv1connect"
	"warden/internal/command"
	"warden/internal/pki"
	"warden/internal/signer/sshprincipal"
)

// EnrollOptions is what a new server is given.
type EnrollOptions struct {
	Hub         string // host:port of the enrollment listener
	Fingerprint [32]byte
	Token       string
	StateDir    string
	SSHDir      string // sshprincipal.Dir when empty
	Force       bool   // replace an existing identity, after its certificate expired
	Host        *wardenv1.HostInfo
	Now         func() time.Time
}

// ParseFingerprint reads a SHA-256 as an install command prints it.
func ParseFingerprint(s string) ([32]byte, error) {
	var out [32]byte
	s = strings.ReplaceAll(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "sha256:"), ":", "")
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(out) {
		return out, errors.New("the CA fingerprint must be 64 hexadecimal digits")
	}
	copy(out[:], b)
	return out, nil
}

// Enroll gives this server an identity. It returns the server ID, and does
// nothing when the server already has one.
func Enroll(ctx context.Context, opt EnrollOptions) (serverID string, already bool, err error) {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.SSHDir == "" {
		opt.SSHDir = sshprincipal.Dir
	}
	if !opt.Force {
		id, err := loadIdentity(opt.StateDir)
		if err == nil {
			return id.serverID, true, nil
		}
		if !errors.Is(err, ErrNotEnrolled) {
			return "", false, fmt.Errorf("existing identity is unreadable, use --force: %w", err)
		}
	}
	if opt.Token == "" || len(opt.Token) > 512 {
		return "", false, errors.New("missing or oversized enrollment token")
	}
	host, _, err := net.SplitHostPort(opt.Hub)
	if err != nil || host == "" {
		return "", false, errors.New("the hub address must be host:port")
	}
	dir := filepath.Join(opt.StateDir, identityDir)
	for _, d := range []string{opt.StateDir, dir} {
		if err := privateDir(d); err != nil {
			return "", false, err
		}
	}
	tlsConf, err := pki.EnrollmentClientConfig(opt.Fingerprint, host, opt.Now)
	if err != nil {
		return "", false, err
	}
	transport := &http.Transport{TLSClientConfig: tlsConf, ForceAttemptHTTP2: true}
	defer transport.CloseIdleConnections()
	client := wardenv1connect.NewEnrollmentServiceClient(
		&http.Client{Transport: transport, Timeout: 30 * time.Second},
		(&url.URL{Scheme: "https", Host: opt.Hub}).String(), connect.WithReadMaxBytes(maxIdentity))

	key, csr, err := newKey()
	if err != nil {
		return "", false, err
	}
	res, err := client.Enroll(ctx, connect.NewRequest(&wardenv1.EnrollRequest{Token: opt.Token, CsrDer: csr, Host: opt.Host}))
	if err != nil {
		return "", false, fmt.Errorf("enroll: %w", err)
	}
	msg := res.Msg
	if !hasFingerprint(msg.GetCaChainDer(), opt.Fingerprint) {
		return "", false, errors.New("enroll: the returned CA chain lacks the pinned CA")
	}
	id := &identity{dir: dir}
	if err := id.use(key, msg.GetCertificateDer(), msg.GetCaChainDer()); err != nil {
		return "", false, fmt.Errorf("enroll: %w", err)
	}
	if id.serverID != msg.GetServerId() {
		return "", false, errors.New("enroll: certificate and response name different servers")
	}
	// The certificate itself has to come from the pinned CA, not merely
	// from any CA in the list.
	pinned := x509.NewCertPool()
	for _, ca := range id.cas {
		if pki.Fingerprint(ca) == opt.Fingerprint {
			pinned.AddCert(ca)
		}
	}
	if _, err := id.leaf.Verify(x509.VerifyOptions{Roots: pinned, CurrentTime: opt.Now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return "", false, fmt.Errorf("enroll: certificate is not from the pinned CA: %w", err)
	}
	if err := validTrust(id.serverID, msg.GetTrust()); err != nil {
		return "", false, fmt.Errorf("enroll: %w", err)
	}
	if err := validHubs(msg.GetHubs()); err != nil {
		return "", false, fmt.Errorf("enroll: %w", err)
	}
	id.trust, id.hubs = msg.GetTrust(), msg.GetHubs()
	// The credentials go last: their presence says enrollment finished.
	if err := startCommandState(opt.StateDir, msg.GetTrust(), msg.GetTerm()); err != nil {
		return "", false, err
	}
	for _, stale := range []string{filepath.Join(dir, updateFile), filepath.Join(opt.StateDir, "leader.json")} {
		if err := os.Remove(stale); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", false, fmt.Errorf("enroll: %w", err)
		}
	}
	if err := id.saveTrust(); err != nil {
		return "", false, err
	}
	if err := id.saveCredentials(); err != nil {
		return "", false, err
	}
	if err := id.installSSHCA(opt.SSHDir, NewOwnWrites(opt.StateDir)); err != nil {
		return id.serverID, false, fmt.Errorf("enrolled, but the SSH CA was not installed: %w", err)
	}
	return id.serverID, false, nil
}

// startCommandState sets where command verification begins: at the term the
// pinned hub is in. A key that stays the same keeps the sequence it has used,
// so that nothing signed for this server before can be replayed. It must run
// before the old trust bundle is overwritten.
func startCommandState(stateDir string, trust *wardenv1.TrustBundle, term uint64) error {
	path := filepath.Join(stateDir, "command-state.json")
	var old journalData
	if err := loadJSON(path, &old); err != nil {
		old = journalData{} // damaged, and about to be replaced
	}
	dir := filepath.Join(stateDir, identityDir)
	saved := &wardenv1.EnrollResponse{}
	if raw, err := readFile(filepath.Join(dir, trustFile), maxIdentity); err == nil {
		if proto.Unmarshal(raw, saved) != nil {
			saved.Reset()
		}
	}
	previous := saved.GetTrust()
	if bundle, _, err := readUpdate(dir); err == nil && bundle != nil {
		previous = bundle
	}
	next := journalData{State: command.State{Term: term, Sequences: map[string]uint64{}}}
	for _, k := range trust.GetKeys() {
		seq, used := old.Sequences[k.GetKeyId()]
		replaced := slices.ContainsFunc(previous.GetKeys(), func(p *wardenv1.TrustedKey) bool {
			return p.GetKeyId() == k.GetKeyId() && !bytes.Equal(p.GetEd25519PublicKey(), k.GetEd25519PublicKey())
		})
		if used && !replaced {
			next.Sequences[k.GetKeyId()] = seq
		}
	}
	if err := saveJSON(path, next); err != nil {
		return fmt.Errorf("enroll: store command state: %w", err)
	}
	return nil
}

func hasFingerprint(chain [][]byte, want [32]byte) bool {
	for _, der := range chain {
		sum := sha256.Sum256(der)
		if subtle.ConstantTimeCompare(sum[:], want[:]) == 1 {
			return true
		}
	}
	return false
}

func validHubs(hubs []*wardenv1.HubEndpoint) error {
	if len(hubs) == 0 || len(hubs) > maxHubs {
		return errors.New("the hub list is empty or too long")
	}
	for _, h := range hubs {
		u, err := url.Parse(h.GetUrl())
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || len(h.GetAddresses()) > maxAddresses {
			return errors.New("unusable hub endpoint")
		}
	}
	return nil
}
