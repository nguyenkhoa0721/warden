// Package pki is the certificate authority for agents and the TLS
// configurations of the hub's agent-facing listeners.
//
// The hub serves two listeners:
//
//   - The agent port (for example :8443) uses AgentPortConfig. A client
//     certificate is mandatory; the handshake itself refuses anything else, so
//     no handler there can be reached anonymously. AgentService lives here.
//   - The enrollment port (for example :8444) uses EnrollmentPortConfig. It asks
//     for no client certificate and must serve EnrollmentService and nothing
//     else, on its own http.Server with its own mux, small body limits and rate
//     limits. The single-use token is what authorizes a request there.
//
// Agents pin the hub CA: during enrollment by the fingerprint printed in the
// install command (EnrollmentClientConfig), afterwards by the CA certificates
// returned at enrollment (AgentClientConfig). The system roots are never used.
// Each hub has its own CA; a trust list holding both lets agents and hubs
// accept either, which is what makes a takeover or a CA rotation possible.
package pki

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	// ClientLifetime is how long an agent certificate is valid.
	ClientLifetime = 30 * 24 * time.Hour
	// RenewAfter is the certificate age at which an agent starts renewing, which
	// leaves 20 days for the hub to be unreachable.
	RenewAfter = 10 * 24 * time.Hour

	caLifetime = 10 * 365 * 24 * time.Hour
	// backdate tolerates an agent clock that runs a little behind the hub's.
	backdate    = 5 * time.Minute
	maxCSRBytes = 4 << 10
	maxCAFile   = 64 << 10
)

var serverIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// ValidServerID reports whether id may appear in a certificate.
func ValidServerID(id string) bool { return serverIDPattern.MatchString(id) }

// CA signs agent and hub certificates with one ECDSA P-256 key.
type CA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	now  func() time.Time
}

// LoadOrCreate loads the CA kept at path, creating it on first use. The file
// holds the certificate and the private key and is readable by its owner only.
func LoadOrCreate(path, name string, now func() time.Time) (*CA, error) {
	ca, err := Load(path, now)
	if !errors.Is(err, fs.ErrNotExist) {
		return ca, err
	}
	if err := create(path, name, now); err != nil {
		return nil, err
	}
	return Load(path, now)
}

// Load reads an existing CA and refuses a file that others can read.
func Load(path string, now func() time.Time) (*CA, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open ca: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat ca: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("ca file has mode %v, want 0600", info.Mode())
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCAFile))
	if err != nil {
		return nil, fmt.Errorf("read ca: %w", err)
	}
	ca := &CA{now: now}
	for {
		var block *pem.Block
		if block, data = pem.Decode(data); block == nil {
			break
		}
		switch block.Type {
		case "CERTIFICATE":
			if ca.cert, err = x509.ParseCertificate(block.Bytes); err != nil {
				return nil, fmt.Errorf("parse ca certificate: %w", err)
			}
		case "PRIVATE KEY":
			key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return nil, errors.New("parse ca key")
			}
			ca.key, _ = key.(*ecdsa.PrivateKey)
		}
	}
	if ca.cert == nil || ca.key == nil || ca.key.Curve != elliptic.P256() {
		return nil, errors.New("ca file lacks a certificate or an ECDSA P-256 key")
	}
	if !ca.cert.IsCA || !ca.key.PublicKey.Equal(ca.cert.PublicKey) {
		return nil, errors.New("ca certificate does not match its key")
	}
	return ca, nil
}

func create(path, name string, now func() time.Time) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate ca key: %w", err)
	}
	serial, err := newSerial()
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now().Add(-backdate),
		NotAfter:              now().Add(caLifetime),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("create ca certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("encode ca key: %w", err)
	}
	data := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...)

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create ca directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".ca-*") // mode 0600
	if err != nil {
		return fmt.Errorf("create ca file: %w", err)
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return fmt.Errorf("write ca file: %w", err)
	}
	// Link rather than rename: an existing CA must never be replaced.
	if err := os.Link(tmp.Name(), path); err != nil {
		return fmt.Errorf("install ca file: %w", err)
	}
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open ca directory: %w", err)
	}
	return errors.Join(d.Sync(), d.Close())
}

// Certificate returns the CA certificate that agents pin.
func (ca *CA) Certificate() *x509.Certificate { return ca.cert }

// ParseCSR checks a certificate request. Only its public key is meaningful:
// every name, extension and attribute it asks for is ignored by the caller.
func ParseCSR(der []byte) (crypto.PublicKey, error) {
	if len(der) == 0 || len(der) > maxCSRBytes {
		return nil, errors.New("certificate request has an unacceptable size")
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, fmt.Errorf("parse certificate request: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("check certificate request signature: %w", err)
	}
	switch k := csr.PublicKey.(type) {
	case ed25519.PublicKey:
		return k, nil
	case *ecdsa.PublicKey:
		if k.Curve == elliptic.P256() || k.Curve == elliptic.P384() {
			return k, nil
		}
	}
	return nil, errors.New("certificate request uses a key type that is not allowed")
}

// IssueClient returns a certificate for the request's key that identifies
// serverID. The ID comes from the hub's enrollment record, never from the
// request.
func (ca *CA) IssueClient(csrDER []byte, serverID string) ([]byte, error) {
	if !ValidServerID(serverID) {
		return nil, errors.New("invalid server ID")
	}
	pub, err := ParseCSR(csrDER)
	if err != nil {
		return nil, err
	}
	return ca.sign(&x509.Certificate{
		Subject:     pkix.Name{CommonName: serverID},
		NotBefore:   ca.now().Add(-backdate),
		NotAfter:    ca.now().Add(ClientLifetime),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:        []*url.URL{{Scheme: "warden", Host: "server", Path: "/" + serverID}},
	}, pub)
}

// Renew issues a new certificate for the server named in the certificate the
// caller authenticated with. peer must come from a verified TLS connection.
func (ca *CA) Renew(ctx context.Context, peer *x509.Certificate, csrDER []byte, revocations Revocations) ([]byte, error) {
	id, err := checkCertificate(ctx, peer, revocations)
	if err != nil {
		return nil, err
	}
	if !ca.now().Before(peer.NotAfter) {
		return nil, errors.New("certificate has expired, enroll again")
	}
	return ca.IssueClient(csrDER, id)
}

// IssueServer creates a key and certificate for a hub listener. The CA
// certificate is part of the chain so that an enrolling agent can find it.
func (ca *CA) IssueServer(dnsNames []string, ips []net.IP, lifetime time.Duration) (tls.Certificate, error) {
	if len(dnsNames)+len(ips) == 0 || lifetime <= 0 {
		return tls.Certificate{}, errors.New("server certificate needs a name and a lifetime")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate server key: %w", err)
	}
	der, err := ca.sign(&x509.Certificate{
		Subject:     pkix.Name{CommonName: "warden-hub"},
		NotBefore:   ca.now().Add(-backdate),
		NotAfter:    ca.now().Add(lifetime),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    dnsNames,
		IPAddresses: ips,
	}, &key.PublicKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key}, nil
}

func (ca *CA) sign(tmpl *x509.Certificate, pub crypto.PublicKey) ([]byte, error) {
	var err error
	if tmpl.SerialNumber, err = newSerial(); err != nil {
		return nil, err
	}
	tmpl.BasicConstraintsValid = true
	if tmpl.NotAfter.After(ca.cert.NotAfter) {
		tmpl.NotAfter = ca.cert.NotAfter
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		return nil, fmt.Errorf("sign certificate: %w", err)
	}
	return der, nil
}

func newSerial() (*big.Int, error) {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("choose serial number: %w", err)
	}
	return n, nil
}

// Fingerprint is the SHA-256 of a certificate, as printed in install commands.
func Fingerprint(cert *x509.Certificate) [32]byte { return sha256.Sum256(cert.Raw) }

// ServerID returns the identity in an agent certificate. The certificate must
// already have been verified against a trusted CA; this only reads it.
func ServerID(cert *x509.Certificate) (string, error) {
	if cert == nil || cert.IsCA || len(cert.URIs) != 1 || len(cert.DNSNames)+len(cert.IPAddresses)+len(cert.EmailAddresses) != 0 {
		return "", errors.New("not an agent certificate")
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(cert.UnknownExtKeyUsage) != 0 {
		return "", errors.New("not an agent certificate")
	}
	u := cert.URIs[0]
	id, ok := strings.CutPrefix(u.String(), "warden://server/")
	if !ok || !ValidServerID(id) {
		return "", errors.New("certificate does not name a server")
	}
	return id, nil
}

// NeedsRenewal reports whether an agent should renew its certificate.
func NeedsRenewal(cert *x509.Certificate, now time.Time) bool {
	return !now.Before(cert.NotBefore.Add(backdate + RenewAfter))
}
