package runtime

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/command"
	"warden/internal/pki"
	"warden/internal/signer/sshprincipal"
)

// ErrNotEnrolled means the state directory holds no identity.
var ErrNotEnrolled = errors.New("this server is not enrolled")

const (
	identityDir  = "identity"
	credFile     = "agent.pem" // key, certificate and CA chain, replaced as one
	trustFile    = "trust.pb"
	issuerBlock  = "ISSUER CERTIFICATE"
	maxIdentity  = 1 << 20
	maxHubs      = 4
	maxAddresses = 16
)

// identity is who this agent is and whom it believes.
type identity struct {
	dir string

	mu       sync.RWMutex
	serverID string
	cert     tls.Certificate
	leaf     *x509.Certificate
	cas      []*x509.Certificate
	trust    *wardenv1.TrustBundle
	hubs     []*wardenv1.HubEndpoint // as enrolled
	added    []addedHub
	// issuer signed the current certificate when an enrolled CA did not. It
	// verifies our own file only and is never trusted for a connection.
	issuer *x509.Certificate
}

func loadIdentity(stateDir string) (*identity, error) {
	id := &identity{dir: filepath.Join(stateDir, identityDir)}
	creds, err := readFile(filepath.Join(id.dir, credFile), maxIdentity)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotEnrolled
	}
	if err != nil {
		return nil, fmt.Errorf("read identity: %w", err)
	}
	raw, err := readFile(filepath.Join(id.dir, trustFile), maxIdentity)
	if err != nil {
		return nil, fmt.Errorf("read trust bundle: %w", err)
	}
	saved := &wardenv1.EnrollResponse{}
	if err := proto.Unmarshal(raw, saved); err != nil {
		return nil, fmt.Errorf("parse trust bundle: %w", err)
	}
	var keyDER []byte
	var certs [][]byte
	var issuer []byte
	for block, rest := pem.Decode(creds); block != nil; block, rest = pem.Decode(rest) {
		switch block.Type {
		case "PRIVATE KEY":
			keyDER = block.Bytes
		case issuerBlock:
			issuer = block.Bytes
		default:
			certs = append(certs, block.Bytes)
		}
	}
	key, err := x509.ParsePKCS8PrivateKey(keyDER)
	if err != nil || len(certs) < 2 {
		return nil, errors.New("identity file is damaged")
	}
	var issuers [][]byte
	if issuer != nil {
		issuers = append(issuers, issuer)
	}
	if err := id.use(key, certs[0], certs[1:], issuers...); err != nil {
		return nil, err
	}
	if id.serverID != saved.GetServerId() {
		return nil, errors.New("certificate and trust bundle name different servers")
	}
	id.trust, id.hubs = saved.GetTrust(), saved.GetHubs()
	bundle, added, err := readUpdate(id.dir)
	if err != nil {
		return nil, fmt.Errorf("read updated trust: %w", err)
	}
	if bundle != nil {
		id.trust, id.added = bundle, added
	}
	return id, nil
}

// use checks a key and certificate chain and adopts them. A certificate may
// come from a CA in chain or from one of issuers, which is then remembered and
// not added to the CAs. Callers hold mu or own id exclusively.
func (id *identity) use(key any, certDER []byte, chain [][]byte, issuers ...[]byte) error {
	signer, ok := key.(crypto.Signer)
	if !ok {
		return errors.New("unusable private key")
	}
	leaf, err := x509.ParseCertificate(certDER)
	if err != nil {
		return fmt.Errorf("parse certificate: %w", err)
	}
	pub, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(signer.Public()) {
		return errors.New("certificate is for another key")
	}
	serverID, err := pki.ServerID(leaf)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	var cas []*x509.Certificate
	for _, der := range chain {
		ca, err := x509.ParseCertificate(der)
		if err != nil || !ca.IsCA {
			return errors.New("trust list holds something that is not a CA")
		}
		roots.AddCert(ca)
		cas = append(cas, ca)
	}
	var others []*x509.Certificate
	for _, der := range issuers {
		ca, err := x509.ParseCertificate(der)
		if err != nil || !ca.IsCA {
			return errors.New("trust list holds something that is not a CA")
		}
		roots.AddCert(ca)
		others = append(others, ca)
	}
	// Verified as of its own start, so that an expired certificate still
	// loads and the protection it configures keeps running.
	verified, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: leaf.NotBefore.Add(time.Second), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		return fmt.Errorf("certificate does not chain to the hub CA: %w", err)
	}
	var issuer *x509.Certificate
	enrolled := slices.ContainsFunc(verified, func(path []*x509.Certificate) bool {
		return slices.ContainsFunc(cas, path[len(path)-1].Equal)
	})
	if !enrolled {
		for _, ca := range others {
			if ca.Equal(verified[0][len(verified[0])-1]) {
				issuer = ca
			}
		}
	}
	id.serverID, id.leaf, id.cas, id.issuer = serverID, leaf, cas, issuer
	id.cert = tls.Certificate{Certificate: [][]byte{certDER}, PrivateKey: signer, Leaf: leaf}
	return nil
}

func (id *identity) saveCredentials() error {
	der, err := x509.MarshalPKCS8PrivateKey(id.cert.PrivateKey)
	if err != nil {
		return err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: id.leaf.Raw})...)
	for _, ca := range id.cas {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})...)
	}
	if id.issuer != nil {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: issuerBlock, Bytes: id.issuer.Raw})...)
	}
	return writeFile(filepath.Join(id.dir, credFile), out, 0o600)
}

func (id *identity) saveTrust() error {
	b, err := proto.Marshal(&wardenv1.EnrollResponse{ServerId: id.serverID, Trust: id.trust, Hubs: id.hubs})
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(id.dir, trustFile), b, 0o600)
}

func (id *identity) credentials() (tls.Certificate, *x509.Certificate, []*x509.Certificate) {
	id.mu.RLock()
	defer id.mu.RUnlock()
	return id.cert, id.leaf, id.cas
}

// renewed switches to a new key and certificate, on disk first. The trusted CAs
// stay as they are: a hub cannot add one by renewing a certificate.
func (id *identity) renewed(key *ecdsa.PrivateKey, certDER []byte) error {
	id.mu.Lock()
	defer id.mu.Unlock()
	next := &identity{dir: id.dir}
	chain := make([][]byte, 0, len(id.cas))
	for _, ca := range id.cas {
		chain = append(chain, ca.Raw)
	}
	var issuers [][]byte
	if id.issuer != nil {
		issuers = append(issuers, id.issuer.Raw)
	}
	for _, x := range id.added {
		issuers = append(issuers, x.CA)
	}
	if err := next.use(key, certDER, chain, issuers...); err != nil {
		return err
	}
	if next.serverID != id.serverID {
		return errors.New("renewed certificate names another server")
	}
	if err := next.saveCredentials(); err != nil {
		return err
	}
	id.cert, id.leaf, id.cas, id.issuer = next.cert, next.leaf, next.cas, next.issuer
	return nil
}

// approves reports whether keyID may sign commands a person approved.
func (id *identity) approves(keyID string) bool {
	id.mu.RLock()
	defer id.mu.RUnlock()
	for _, k := range id.trust.GetKeys() {
		if k.GetKeyId() == keyID {
			return k.GetMaxClass() >= wardenv1.CommandClass_COMMAND_CLASS_APPROVED
		}
	}
	return false
}

// installSSHCA fills the CA file sshd trusts, when the installer set the
// terminal up by creating its directory.
func (id *identity) installSSHCA(dir string, own *OwnWrites) error {
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	id.mu.RLock()
	defer id.mu.RUnlock()
	var b strings.Builder
	for _, line := range id.trust.GetSshCaAuthorizedKeys() {
		if len(line) > 4096 || strings.ContainsAny(line, "\r\n") {
			return errors.New("malformed SSH CA key")
		}
		b.WriteString(line + "\n")
	}
	path := filepath.Join(dir, filepath.Base(sshprincipal.CAFile))
	if old, err := readFile(path, maxIdentity); err == nil && string(old) == b.String() {
		return nil
	}
	if err := own.Wrote(path, []byte(b.String()), uint32(sshprincipal.FileMode)); err != nil {
		return err
	}
	return writeFile(path, []byte(b.String()), sshprincipal.FileMode)
}

// validTrust refuses a bundle a verifier would not accept, or one that could
// never approve anything.
func validTrust(serverID string, trust *wardenv1.TrustBundle) error {
	if _, err := command.NewVerifier(serverID, trust, &memoryState{}, time.Now); err != nil {
		return err
	}
	for _, k := range trust.GetKeys() {
		if k.GetMaxClass() >= wardenv1.CommandClass_COMMAND_CLASS_APPROVED {
			return nil
		}
	}
	return errors.New("trust bundle has no key that can approve commands")
}

type memoryState struct{ s command.State }

func (m *memoryState) Load() (command.State, error) { return m.s, nil }
func (m *memoryState) Save(s command.State) error   { m.s = s; return nil }

func newKey() (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate key: %w", err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return nil, nil, fmt.Errorf("create certificate request: %w", err)
	}
	return key, csr, nil
}
