package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/command"
	"warden/internal/hub/store"
	"warden/internal/pki"
	"warden/internal/signer"
)

// Peer is what one hub of a pair needs to know of the other. All of it is
// public; "warden-hub init" writes this hub's own to peer.json.
type Peer struct {
	URL             string   `json:"url"` // what agents dial
	PublicURL       string   `json:"public_url"`
	Addresses       []string `json:"addresses"`
	CACertificate   string   `json:"ca_certificate"` // PEM
	HubKeyID        string   `json:"hub_key_id"`
	HubKey          []byte   `json:"hub_key"`
	ApprovalKeyID   string   `json:"approval_key_id"`
	ApprovalKey     []byte   `json:"approval_key"`
	SSHCAAuthorized string   `json:"ssh_ca_authorized"`
	// ReplicaPath is where that hub writes its replica; empty for a standby,
	// which writes none.
	ReplicaPath string `json:"replica_path,omitempty"`
}

// File names inside the state directory.
const (
	caFile     = "ca.pem"
	hubKeyFile = "hub.key"
	hubIDFile  = "hub-id"
	haFile     = "ha.json"
	peerFile   = "peer.json"
)

// ReadPeer reads the other hub's peer.json.
func ReadPeer(path string) (*Peer, error) {
	b, err := readSmall(path)
	if err != nil {
		return nil, err
	}
	var p Peer
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("read peer file: %w", err)
	}
	if _, err := p.certificate(); err != nil {
		return nil, err
	}
	if p.HubKeyID == "" || len(p.HubKey) != ed25519.PublicKeySize || p.ApprovalKeyID == "" ||
		len(p.ApprovalKey) != ed25519.PublicKeySize || !strings.HasPrefix(p.URL, "https://") {
		return nil, errors.New("read peer file: a field is missing")
	}
	return &p, nil
}

func (p *Peer) certificate() (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(p.CACertificate))
	if block == nil {
		return nil, errors.New("read peer file: no CA certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("read peer CA: %w", err)
	}
	return cert, nil
}

func readSmall(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 64<<10))
}

// writeNew creates a file of mode 0600 that must not exist yet.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Sync(), f.Close())
}

// identity is who this hub is towards agents and the other hub.
type identity struct {
	hubID  string
	ca     *pki.CA
	hubKey *command.Signer
	public ed25519.PublicKey
}

func loadIdentity(cfg *Config) (*identity, error) {
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create state directory: %w", err)
	}
	id := &identity{hubID: cfg.HubID}
	path := filepath.Join(cfg.StateDir, hubIDFile)
	stored, err := readSmall(path)
	switch {
	case err == nil && id.hubID == "":
		id.hubID = strings.TrimSpace(string(stored))
	case errors.Is(err, fs.ErrNotExist):
		if id.hubID == "" {
			var b [4]byte
			rand.Read(b[:])
			id.hubID = "hub-" + hex.EncodeToString(b[:])
		}
		if err := writeNew(path, []byte(id.hubID+"\n")); err != nil {
			return nil, fmt.Errorf("keep hub ID: %w", err)
		}
	case err != nil:
		return nil, fmt.Errorf("read hub ID: %w", err)
	}
	if !hubIDPattern.MatchString(id.hubID) {
		return nil, errors.New("the stored hub ID is not valid")
	}

	if id.ca, err = pki.LoadOrCreate(filepath.Join(cfg.StateDir, caFile), "Warden "+id.hubID, cfg.Now); err != nil {
		return nil, fmt.Errorf("hub CA: %w", err)
	}

	path = filepath.Join(cfg.StateDir, hubKeyFile)
	seed, err := readSmall(path)
	if errors.Is(err, fs.ErrNotExist) {
		seed = make([]byte, ed25519.SeedSize)
		rand.Read(seed)
		err = writeNew(path, seed)
	}
	if err != nil {
		return nil, fmt.Errorf("hub command key: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("the hub command key file is damaged")
	}
	key := ed25519.NewKeyFromSeed(seed)
	id.public = key.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(id.public)
	if id.hubKey, err = command.NewSigner("hub-"+hex.EncodeToString(sum[:8]), key); err != nil {
		return nil, fmt.Errorf("hub command key: %w", err)
	}
	return id, nil
}

// cipherFor names a key by its hash, so that both hubs call a shared key alike.
func cipherFor(cfg *Config) (*store.Cipher, error) {
	name := func(key []byte) string {
		sum := sha256.Sum256(append([]byte("warden key id\n"), key...))
		return "k" + base64.RawURLEncoding.EncodeToString(sum[:6])
	}
	c, err := store.NewCipher(name(cfg.MasterKey), cfg.MasterKey)
	if err != nil {
		return nil, err
	}
	if cfg.PeerMasterKey != nil && name(cfg.PeerMasterKey) != name(cfg.MasterKey) {
		if err := c.AddKey(name(cfg.PeerMasterKey), cfg.PeerMasterKey); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// hubAddresses returns the configured addresses, or those the agents' URL names.
func hubAddresses(ctx context.Context, cfg *Config) []netip.Addr {
	if len(cfg.HubAddresses) > 0 {
		return cfg.HubAddresses
	}
	u, err := url.Parse(cfg.AgentURL)
	if err != nil {
		return nil
	}
	if a, err := netip.ParseAddr(u.Hostname()); err == nil {
		return []netip.Addr{a}
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	list, err := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
	if err != nil {
		cfg.Log.Warn("hub addresses unknown; set them so that isolated servers can still reach the hub", "error", err)
		return nil
	}
	for i := range list {
		list[i] = list[i].Unmap()
	}
	return list
}

// trustedKeys are a hub's two command keys, with what each may sign.
func trustedKeys(hubKeyID string, hubKey []byte, approvalKeyID string, approvalKey []byte) []*wardenv1.TrustedKey {
	return []*wardenv1.TrustedKey{
		{KeyId: hubKeyID, Ed25519PublicKey: hubKey, MaxClass: wardenv1.CommandClass_COMMAND_CLASS_AUTOMATIC},
		{KeyId: approvalKeyID, Ed25519PublicKey: approvalKey, MaxClass: wardenv1.CommandClass_COMMAND_CLASS_APPROVED},
	}
}

// trust is what agents must accept from the other hub.
func (p *Peer) trust() *wardenv1.TrustBundle {
	out := &wardenv1.TrustBundle{Keys: trustedKeys(p.HubKeyID, p.HubKey, p.ApprovalKeyID, p.ApprovalKey)}
	if p.SSHCAAuthorized != "" {
		out.SshCaAuthorizedKeys = []string{p.SSHCAAuthorized}
	}
	return out
}

// trust is what an enrolling agent pins: the keys of both hubs.
func trust(id *identity, keys signer.PublicKeys, peer *Peer) *wardenv1.TrustBundle {
	out := &wardenv1.TrustBundle{
		Keys:                trustedKeys(id.hubKey.KeyID(), id.public, keys.ApprovalKeyID, keys.ApprovalKey),
		SshCaAuthorizedKeys: []string{keys.SSHCAAuthorized},
	}
	if peer != nil {
		other := peer.trust()
		out.Keys = append(out.Keys, other.Keys...)
		out.SshCaAuthorizedKeys = append(out.SshCaAuthorizedKeys, other.SshCaAuthorizedKeys...)
	}
	return out
}

// Init creates what a new hub needs and writes peer.json, the file the other
// hub of a pair is given. It returns the fingerprint of the hub's CA.
func Init(ctx context.Context, cfg Config, keys signer.PublicKeys) (fingerprint, peerPath string, err error) {
	if err := cfg.validate(); err != nil {
		return "", "", err
	}
	id, err := loadIdentity(&cfg)
	if err != nil {
		return "", "", err
	}
	if !cfg.Standby {
		cipher, err := cipherFor(&cfg)
		if err != nil {
			return "", "", err
		}
		st, err := store.Open(ctx, store.Options{Dir: cfg.StateDir, Cipher: cipher, Now: cfg.Now})
		if err != nil {
			return "", "", err
		}
		if err := st.Close(); err != nil {
			return "", "", err
		}
	}
	p := Peer{URL: cfg.AgentURL, PublicURL: cfg.PublicURL, Addresses: []string{},
		CACertificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: id.ca.Certificate().Raw})),
		HubKeyID:      id.hubKey.KeyID(), HubKey: id.public, ApprovalKeyID: keys.ApprovalKeyID, ApprovalKey: keys.ApprovalKey,
		SSHCAAuthorized: keys.SSHCAAuthorized}
	if !cfg.Standby && cfg.Replica != nil {
		p.ReplicaPath = cfg.ReplicaPath
	}
	for _, a := range hubAddresses(ctx, &cfg) {
		p.Addresses = append(p.Addresses, a.String())
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return "", "", err
	}
	peerPath = filepath.Join(cfg.StateDir, peerFile)
	if err := os.WriteFile(peerPath, b, 0o600); err != nil {
		return "", "", err
	}
	sum := pki.Fingerprint(id.ca.Certificate())
	return hex.EncodeToString(sum[:]), peerPath, nil
}

// Backup copies the databases into dir while the hub runs. The copy holds
// secrets only encrypted; the master key is not part of it.
func Backup(ctx context.Context, cfg Config, dir string) error {
	if !filepath.IsAbs(dir) {
		return errors.New("the backup directory must be an absolute path")
	}
	cipher, err := cipherFor(&cfg)
	if err != nil {
		return fmt.Errorf("encryption key: %w", err)
	}
	options := store.Options{Dir: cfg.StateDir, Cipher: cipher}
	// Opening for writing could migrate or create a database; look first.
	look, err := store.OpenReadOnly(ctx, options)
	if err != nil {
		return fmt.Errorf("open the database: %w", err)
	}
	if err := look.Close(); err != nil {
		return err
	}
	st, err := store.Open(ctx, options)
	if err != nil {
		return fmt.Errorf("open the database: %w", err)
	}
	return errors.Join(st.Backup(ctx, dir), st.Close())
}
