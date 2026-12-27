package probe_test

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"warden/internal/hub/adapter/probe"
)

func TestGuard(t *testing.T) {
	blocked := []string{"127.0.0.1", "::1", "0.0.0.0", "0.1.2.3", "::", "169.254.169.254", "fe80::1", "224.0.0.1",
		"::ffff:127.0.0.1", "::ffff:169.254.169.254", "100.100.100.200", "168.63.129.16", "fd00:ec2::254",
		"64:ff9b::a9fe:a9fe", "2002:7f00:0001::", "::7f00:1", "255.255.255.255"}
	for _, a := range blocked {
		if err := (probe.Guard{}).Check(netip.MustParseAddr(a)); !errors.Is(err, probe.ErrBlockedAddress) {
			t.Errorf("%s was allowed", a)
		}
	}
	for _, a := range []string{"10.0.0.1", "192.168.1.1", "1.1.1.1", "2606:4700::1"} {
		if err := (probe.Guard{}).Check(netip.MustParseAddr(a)); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
	if (probe.Guard{BlockPrivate: true}).Check(netip.MustParseAddr("10.0.0.1")) == nil {
		t.Error("private address allowed")
	}
	if (probe.Guard{AllowLoopback: true}).Check(netip.MustParseAddr("169.254.169.254")) == nil {
		t.Error("metadata address allowed")
	}
}

func TestChecks(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://169.254.169.254/", http.StatusFound)
			return
		}
		if r.URL.Path == "/down" {
			w.WriteHeader(503)
		}
	}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.NotFoundHandler())
	defer secure.Close()
	roots := x509.NewCertPool()
	roots.AddCert(secure.Certificate())

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := l.Addr().String()
	l.Close()

	open := probe.New(probe.Options{Guard: probe.Guard{AllowLoopback: true}, RootCAs: roots, Concurrency: 2})
	got := open.CheckAll(context.Background(), []probe.Target{
		{ID: "ok", Kind: probe.HTTP, Address: plain.URL},
		{ID: "redirect", Kind: probe.HTTP, Address: plain.URL + "/redirect"},
		{ID: "down", Kind: probe.HTTP, Address: plain.URL + "/down"},
		{ID: "tcp", Kind: probe.TCP, Address: plain.Listener.Addr().String()},
		{ID: "refused", Kind: probe.TCP, Address: closed},
		{ID: "tls", Kind: probe.TLS, Address: secure.Listener.Addr().String()},
		{ID: "scheme", Kind: probe.HTTP, Address: "file:///etc/passwd"},
	})
	want := []bool{true, true, false, true, false, true, false}
	for i, r := range got {
		if r.Up != want[i] {
			t.Errorf("%s: up=%v error=%q", r.TargetID, r.Up, r.Error)
		}
	}
	if got[5].CertExpiresAt.IsZero() {
		t.Error("no expiry for tls")
	}

	untrusted := probe.New(probe.Options{Guard: probe.Guard{AllowLoopback: true}}).
		Check(context.Background(), probe.Target{Kind: probe.TLS, Address: secure.Listener.Addr().String()})
	if untrusted.Up || untrusted.CertExpiresAt.IsZero() {
		t.Errorf("untrusted certificate: %+v", untrusted)
	}

	for _, k := range []probe.Target{
		{Kind: probe.HTTP, Address: plain.URL + "/?token=hunter2"},
		{Kind: probe.TCP, Address: closed},
		{Kind: probe.TLS, Address: secure.Listener.Addr().String()},
	} {
		r := probe.New(probe.Options{}).Check(context.Background(), k)
		if r.Up || !strings.Contains(r.Error, "not allowed") {
			t.Errorf("guard: %+v", r)
		}
	}
}
