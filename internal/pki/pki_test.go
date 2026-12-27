package pki

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

func at(t time.Time) func() time.Time { return func() time.Time { return t } }

type revoked struct {
	ids map[string]bool
	err error
}

func (r *revoked) IsRevoked(_ context.Context, id string, _ *big.Int) (bool, error) {
	return r.ids[id], r.err
}

func newCA(t *testing.T) *CA {
	t.Helper()
	ca, err := LoadOrCreate(filepath.Join(t.TempDir(), "pki", "ca.pem"), "test", at(t0))
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func newKey(t testing.TB) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func csr(t testing.TB, key crypto.Signer, tmpl *x509.CertificateRequest) []byte {
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func client(t *testing.T, ca *CA, id string) tls.Certificate {
	t.Helper()
	key := newKey(t)
	der, err := ca.IssueClient(csr(t, key, &x509.CertificateRequest{}), id)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.pem")
	first, err := LoadOrCreate(path, "x", at(t0))
	if err != nil {
		t.Fatal(err)
	}
	second, err := LoadOrCreate(path, "x", at(t0))
	if err != nil || !first.Certificate().Equal(second.Certificate()) {
		t.Fatalf("reload: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", info.Mode(), err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, at(t0)); err == nil {
		t.Fatal("loaded a group readable key")
	}
}

func TestIssueIgnoresRequestedNames(t *testing.T) {
	ca := newCA(t)
	evil := &url.URL{Scheme: "warden", Host: "server", Path: "/other"}
	der, err := ca.IssueClient(csr(t, newKey(t), &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "other", Organization: []string{"o"}},
		URIs:     []*url.URL{evil},
		DNSNames: []string{"hub.example.com"},
	}), "srv_1")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	id, err := ServerID(cert)
	if err != nil || id != "srv_1" || cert.Subject.CommonName != "srv_1" || len(cert.DNSNames) != 0 || cert.IsCA {
		t.Fatalf("id %q err %v cert %v %v", id, err, cert.Subject, cert.DNSNames)
	}
	if got := cert.NotAfter.Sub(t0); got != ClientLifetime {
		t.Fatalf("lifetime %v", got)
	}
	if NeedsRenewal(cert, t0.Add(RenewAfter-time.Second)) || !NeedsRenewal(cert, t0.Add(RenewAfter)) {
		t.Fatal("renewal day")
	}
}

func TestRefusals(t *testing.T) {
	ca := newCA(t)
	weak, _ := rsa.GenerateKey(rand.Reader, 2048)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	bad := csr(t, newKey(t), &x509.CertificateRequest{})
	bad[len(bad)-1] ^= 1
	for name, der := range map[string][]byte{
		"rsa": csr(t, weak, &x509.CertificateRequest{}), "p521": csr(t, p521, &x509.CertificateRequest{}),
		"bad signature": bad, "garbage": []byte("x"), "huge": make([]byte, maxCSRBytes+1),
	} {
		if _, err := ca.IssueClient(der, "srv_1"); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	_, ed, _ := ed25519.GenerateKey(nil)
	good := csr(t, ed, &x509.CertificateRequest{})
	for _, id := range []string{"", "a/b", "../x", "a b"} {
		if _, err := ca.IssueClient(good, id); err == nil {
			t.Errorf("server ID %q accepted", id)
		}
	}
}

// handshake returns the server ID the hub saw, or the error from either side.
func handshake(t *testing.T, server, agent *tls.Config) (string, error) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	type result struct {
		id  string
		err error
	}
	done := make(chan result, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			done <- result{err: err}
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		s := tls.Server(c, server)
		if err := s.Handshake(); err != nil {
			done <- result{err: err}
			return
		}
		state := s.ConnectionState()
		var id string
		if len(state.PeerCertificates) > 0 {
			id, _ = ServerID(state.PeerCertificates[0])
		}
		_, err = s.Write([]byte("k"))
		done <- result{id: id, err: err}
	}()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	_, clientErr := io.ReadFull(tls.Client(c, agent), make([]byte, 1))
	c.Close()
	r := <-done
	return r.id, errors.Join(r.err, clientErr)
}

func TestTLS(t *testing.T) {
	caA, caB, other := newCA(t), newCA(t), newCA(t)
	certA, err := caA.IssueServer([]string{"a.example.com"}, nil, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certB, err := caB.IssueServer([]string{"b.example.com"}, nil, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	trust := []*x509.Certificate{caA.Certificate(), caB.Certificate()}
	rev := &revoked{ids: map[string]bool{"gone": true}}
	server := func(cert tls.Certificate, now time.Time, r Revocations) *tls.Config {
		c, err := AgentPortConfig(cert, trust, r, at(now))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	agent := func(cert tls.Certificate, roots []*x509.Certificate, name string) *tls.Config {
		c, err := AgentClientConfig(cert, roots, name, at(t0))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	good := client(t, caA, "srv_1")

	for name, s := range map[string]*tls.Config{"own hub": server(certA, t0, rev), "other hub": server(certB, t0, rev)} {
		hub := "a.example.com"
		if name == "other hub" {
			hub = "b.example.com"
		}
		if id, err := handshake(t, s, agent(good, trust, hub)); err != nil || id != "srv_1" {
			t.Errorf("%s: %q %v", name, id, err)
		}
	}

	noCert := agent(good, trust, "a.example.com")
	noCert.Certificates = nil
	old := agent(good, trust, "a.example.com")
	old.MinVersion, old.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	hubAsClient := agent(certB, trust, "a.example.com")
	later := t0.Add(ClientLifetime + time.Hour)
	longCert, _ := caA.IssueServer([]string{"a.example.com"}, nil, 90*24*time.Hour)
	lateAgent := agent(good, trust, "a.example.com")
	lateAgent.Time = at(later)

	tests := map[string]struct{ server, agent *tls.Config }{
		"no client certificate":   {server(certA, t0, rev), noCert},
		"tls 1.2":                 {server(certA, t0, rev), old},
		"expired":                 {server(longCert, later, rev), lateAgent},
		"revoked":                 {server(certA, t0, rev), agent(client(t, caA, "gone"), trust, "a.example.com")},
		"revocation check broken": {server(certA, t0, &revoked{err: errors.New("db")}), agent(good, trust, "a.example.com")},
		"unknown CA":              {server(certA, t0, rev), agent(client(t, other, "srv_1"), trust, "a.example.com")},
		"hub certificate":         {server(certA, t0, rev), hubAsClient},
		"unpinned hub":            {server(certA, t0, rev), agent(good, []*x509.Certificate{other.Certificate()}, "a.example.com")},
		"wrong hub name":          {server(certA, t0, rev), agent(good, trust, "b.example.com")},
	}
	for name, tt := range tests {
		if _, err := handshake(t, tt.server, tt.agent); err == nil {
			t.Errorf("%s: handshake succeeded", name)
		}
	}

	enroll := func(ca *CA, name string) error {
		c, err := EnrollmentClientConfig(Fingerprint(ca.Certificate()), name, at(t0))
		if err != nil {
			t.Fatal(err)
		}
		_, err = handshake(t, EnrollmentPortConfig(certA), c)
		return err
	}
	if err := enroll(caA, "a.example.com"); err != nil {
		t.Errorf("enrollment: %v", err)
	}
	if enroll(other, "a.example.com") == nil || enroll(caA, "b.example.com") == nil {
		t.Error("enrollment accepted the wrong hub")
	}
}

func TestRenew(t *testing.T) {
	ca := newCA(t)
	cert, _ := x509.ParseCertificate(client(t, ca, "srv_1").Certificate[0])
	req := csr(t, newKey(t), &x509.CertificateRequest{Subject: pkix.Name{CommonName: "other"}})
	rev := &revoked{ids: map[string]bool{}}
	der, err := ca.Renew(context.Background(), cert, req, rev)
	if err != nil {
		t.Fatal(err)
	}
	renewed, _ := x509.ParseCertificate(der)
	if id, _ := ServerID(renewed); id != "srv_1" {
		t.Fatalf("renewed as %q", id)
	}
	rev.ids["srv_1"] = true
	if _, err := ca.Renew(context.Background(), cert, req, rev); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked renewed: %v", err)
	}
	rev.ids["srv_1"] = false
	ca.now = at(t0.Add(ClientLifetime + time.Second))
	if _, err := ca.Renew(context.Background(), cert, req, rev); err == nil {
		t.Fatal("expired renewed")
	}
}

func FuzzParseCSR(f *testing.F) {
	f.Add(csr(f, newKey(f), &x509.CertificateRequest{}))
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, der []byte) { ParseCSR(der) })
}
