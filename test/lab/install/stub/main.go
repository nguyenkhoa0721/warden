// Command stub stands in, during the install test, for programs that do not
// need a person with a passkey (warden-hub, for enrollment) or must not be downloaded (Caddy, CrowdSec).
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
	"warden/gen/warden/v1/wardenv1connect"
	"warden/internal/pki"
)

func main() {
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve": // as warden-hub
		err = hub()
	case "init": // as warden-hub init: nothing to prepare
	case "validate": // as caddy
	case "run": // as caddy
		err = caddy(os.Args[len(os.Args)-1])
	case "lapi": // as crowdsec
		err = lapi(os.Args[2])
	case "spec": // writes a confirmed firewall
		var b []byte
		spec := &wardenv1.FirewallSpec{Revision: 1, Mode: wardenv1.FirewallMode_FIREWALL_MODE_OBSERVE}
		if len(os.Args) > 3 && os.Args[3] == "enforce" {
			spec = enforcing()
		}
		b, err = proto.Marshal(spec)
		if err == nil {
			err = os.WriteFile(os.Args[2], b, 0o600)
		}
	default:
		os.Exit(2)
	}
	if err != nil {
		log.Fatal(err)
	}
}

// enforcing lets everything in, so that only bans can stop a connection.
func enforcing() *wardenv1.FirewallSpec {
	all := []*wardenv1.PortRange{{First: 1, Last: 65535}}
	rule := func(id string, p wardenv1.Protocol) *wardenv1.FirewallRule {
		return &wardenv1.FirewallRule{Id: id, Path: wardenv1.PathKind_PATH_KIND_IP, Protocol: p, Ports: all,
			SourceCidrs: []string{"0.0.0.0/0", "::/0"}}
	}
	return &wardenv1.FirewallSpec{Revision: 2, Mode: wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE,
		Protected: &wardenv1.ProtectedAccess{HubCidrs: []string{"10.255.0.1/32"}, AdminCidrs: []string{"10.255.0.2/32"}, SshPort: 22},
		Rules:     []*wardenv1.FirewallRule{rule("tcp", wardenv1.Protocol_PROTOCOL_TCP), rule("udp", wardenv1.Protocol_PROTOCOL_UDP)}}
}

func server(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second}
}

// enrollment answers the real agent's enrollment, once per start.
type enrollment struct {
	wardenv1connect.UnimplementedEnrollmentServiceHandler
	ca    *pki.CA
	token string
	used  atomic.Bool
}

func (e *enrollment) Enroll(_ context.Context, req *connect.Request[wardenv1.EnrollRequest]) (*connect.Response[wardenv1.EnrollResponse], error) {
	if req.Msg.GetToken() != e.token || !e.used.CompareAndSwap(false, true) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("bad token"))
	}
	const id = "srv_installtest"
	cert, err := e.ca.IssueClient(req.Msg.GetCsrDer(), id)
	if err != nil {
		return nil, err
	}
	trust := &wardenv1.TrustBundle{}
	for name, class := range map[string]wardenv1.CommandClass{
		"hub": wardenv1.CommandClass_COMMAND_CLASS_AUTOMATIC, "signer": wardenv1.CommandClass_COMMAND_CLASS_APPROVED,
	} {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		trust.Keys = append(trust.Keys, &wardenv1.TrustedKey{KeyId: name, Ed25519PublicKey: pub, MaxClass: class})
	}
	sshPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	key, err := ssh.NewPublicKey(sshPub)
	if err != nil {
		return nil, err
	}
	trust.SshCaAuthorizedKeys = []string{strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))}
	return connect.NewResponse(&wardenv1.EnrollResponse{
		ServerId: id, CertificateDer: cert, CaChainDer: [][]byte{e.ca.Certificate().Raw}, Trust: trust,
		Hubs: []*wardenv1.HubEndpoint{{Url: "https://localhost:8443", Addresses: []string{"127.0.0.1"}}},
	}), nil
}

// hub serves the UI port, showing that its user reaches the signer's socket,
// and the enrollment port.
func hub() error {
	if _, err := os.ReadFile(os.Getenv("CREDENTIALS_DIRECTORY") + "/master-key"); err != nil {
		return err
	}
	state := os.Getenv("WARDEN_STATE_DIR")
	ca, err := pki.LoadOrCreate(state+"/ca.pem", "stub hub", time.Now)
	if err != nil {
		return err
	}
	print := pki.Fingerprint(ca.Certificate())
	if err := os.WriteFile(state+"/ca.fingerprint", []byte(hex.EncodeToString(print[:])), 0o600); err != nil {
		return err
	}
	token, err := os.ReadFile(state + "/test-token")
	if err != nil {
		token = []byte("unset")
	}
	cert, err := ca.IssueServer([]string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, 24*time.Hour)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle(wardenv1connect.NewEnrollmentServiceHandler(&enrollment{ca: ca, token: strings.TrimSpace(string(token))}))
	enroll := server(os.Getenv("WARDEN_ENROLL_LISTEN"), mux)
	enroll.TLSConfig = pki.EnrollmentPortConfig(cert)
	go func() { log.Fatal(enroll.ListenAndServeTLS("", "")) }()

	signer := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", os.Getenv("WARDEN_SIGNER_SOCKET"))
		},
	}}
	// As the real hub does: the installer with this address, and the release.
	const release = "/usr/local/share/warden/release"
	ui := http.NewServeMux()
	ui.Handle("/release/", http.StripPrefix("/release/", http.FileServer(http.Dir(release))))
	ui.HandleFunc("/install.sh", func(w http.ResponseWriter, _ *http.Request) {
		script, err := os.ReadFile(release + "/install-agent.sh")
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		_, _ = w.Write(bytes.ReplaceAll(script, []byte("@HUB_URL@"), []byte(os.Getenv("WARDEN_PUBLIC_URL"))))
	})
	ui.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		res, err := signer.Get("http://signer/v1/keys")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer res.Body.Close()
		fmt.Fprintf(w, "stub hub; signer %d\n", res.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(res.Body, 4096))
	})
	return server(os.Getenv("WARDEN_HTTP_LISTEN"), ui).ListenAndServe()
}

// caddy does what the Caddyfile of deploy/hub asks, with a certificate of its
// own. It reads only the domain from the file.
func caddy(file string) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	domain := ""
	for line := range strings.Lines(string(b)) {
		if d, ok := strings.CutSuffix(strings.TrimSpace(line), " {"); ok && domain == "" {
			domain = d
		}
	}
	ca, err := pki.LoadOrCreate("/var/lib/stub-caddy/ca.pem", "stub caddy", time.Now)
	if err != nil {
		return err
	}
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Certificate().Raw})
	if err := os.WriteFile("/var/lib/stub-caddy/root.crt", root, 0o644); err != nil {
		return err
	}
	cert, err := ca.IssueServer([]string{domain}, nil, 24*time.Hour)
	if err != nil {
		return err
	}
	backend, err := url.Parse("http://127.0.0.1:8480")
	if err != nil {
		return err
	}
	s := server("127.0.0.1:443", httputil.NewSingleHostReverseProxy(backend))
	s.TLSConfig = pki.EnrollmentPortConfig(cert)
	return s.ListenAndServeTLS("", "")
}

func lapi(addr string) error {
	return server(addr, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"new":null,"deleted":null}`))
	})).ListenAndServe()
}
