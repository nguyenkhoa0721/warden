package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	wardenv1 "warden/gen/warden/v1"
	"warden/gen/warden/v1/wardenv1connect"
	"warden/internal/pki"
	"warden/internal/signer"
	"warden/internal/signer/authtest"
)

const (
	testRP     = "hub.test"
	testOrigin = "https://hub.test"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// startSigner runs a real warden-signer on a socket.
func startSigner(t *testing.T) (socket, setupCode string) {
	t.Helper()
	// A Unix socket path must be short, which t.TempDir's are not.
	dir, err := os.MkdirTemp("", "ws")
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	key := make([]byte, 32)
	rand.Read(key)
	state := filepath.Join(dir, "state")
	must(t, os.MkdirAll(state, 0o700))
	setupCode, err = signer.Init(state, key, time.Now)
	must(t, err)
	s, err := signer.Open(signer.Config{Dir: state, MasterKey: key, RPID: testRP, Origins: []string{testOrigin}, Now: time.Now})
	must(t, err)
	t.Cleanup(func() { s.Close() })
	socket = filepath.Join(dir, "s.sock")
	quiet := slog.New(slog.DiscardHandler)
	l, err := signer.Listen(socket, -1, []uint32{uint32(os.Getuid())}, quiet)
	must(t, err)
	server := s.Server(quiet)
	go server.Serve(l)
	t.Cleanup(func() { server.Close() })
	return socket, setupCode
}

type testHub struct {
	t     *testing.T
	app   *App
	web   *httptest.Server
	code  string
	logs  *logBuffer
	state string
}

func testConfig(t *testing.T, socket string, logs io.Writer) Config {
	return Config{PublicURL: testOrigin, RPID: testRP, StateDir: t.TempDir(), MasterKey: bytes.Repeat([]byte{7}, 32),
		SignerSocket: socket, AgentURL: "https://localhost:8443", HubAddresses: []netip.Addr{netip.MustParseAddr("192.0.2.1")},
		AdminCIDRs: []netip.Prefix{netip.MustParsePrefix("192.0.2.200/32")},
		Log:        slog.New(slog.NewTextHandler(logs, nil))}
}

func startHub(t *testing.T, change func(*Config)) *testHub {
	t.Helper()
	socket, code := startSigner(t)
	logs := &logBuffer{}
	cfg := testConfig(t, socket, logs)
	if change != nil {
		change(&cfg)
	}
	return run(t, cfg, code, logs)
}

// run starts a hub from a finished configuration.
func run(t *testing.T, cfg Config, code string, logs *logBuffer) *testHub {
	t.Helper()
	a, err := New(context.Background(), cfg)
	must(t, err)
	web := httptest.NewServer(a.Web())
	h := &testHub{t: t, app: a, web: web, code: code, logs: logs, state: cfg.StateDir}
	t.Cleanup(func() {
		a.Drain()
		web.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := a.Close(ctx); err != nil {
			t.Error(err)
		}
		if t.Failed() {
			t.Log(logs.String())
		}
	})
	return h
}

// browser is a person's browser with their passkey.
type browser struct {
	t      *testing.T
	url    string
	cookie string
	key    *authtest.Authenticator
}

func (h *testHub) browser() *browser {
	return &browser{t: h.t, url: h.web.URL, key: authtest.New(testRP, testOrigin)}
}

func (b *browser) request(method, path string, body []byte, headers map[string]string) (int, map[string]any) {
	b.t.Helper()
	req, err := http.NewRequest(method, b.url+"/api/v1"+path, bytes.NewReader(body))
	must(b.t, err)
	req.Host = testRP
	if method != http.MethodGet {
		req.Header.Set("Origin", testOrigin)
		req.Header.Set("X-Warden", "1")
	}
	if b.cookie != "" {
		req.Header.Set("Cookie", b.cookie)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	must(b.t, err)
	defer res.Body.Close()
	for _, c := range res.Cookies() {
		if c.MaxAge < 0 || c.Value == "" {
			b.cookie = ""
		} else {
			b.cookie = c.Name + "=" + c.Value
		}
	}
	raw, err := io.ReadAll(res.Body)
	must(b.t, err)
	var out map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			b.t.Fatalf("%s %s: %d %q", method, path, res.StatusCode, raw)
		}
	}
	return res.StatusCode, out
}

// call makes a request that must succeed.
func (b *browser) call(method, path string, in any) map[string]any {
	b.t.Helper()
	var body []byte
	if in != nil {
		var err error
		body, err = json.Marshal(in)
		must(b.t, err)
	}
	status, out := b.request(method, path, body, nil)
	if status >= 300 {
		b.t.Fatalf("%s %s: %d %v", method, path, status, out)
	}
	return out
}

func errorCode(out map[string]any) string {
	e, _ := out["error"].(map[string]any)
	code, _ := e["code"].(string)
	return code
}

func unb64(t testing.TB, v any) []byte {
	t.Helper()
	s, _ := v.(string)
	b, err := base64.RawURLEncoding.DecodeString(s)
	must(t, err)
	return b
}

func object(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func (b *browser) register(options any) json.RawMessage {
	b.t.Helper()
	o := object(options)
	b.key.UserHandle = unb64(b.t, object(o["user"])["id"])
	return b.key.Register(unb64(b.t, o["challenge"]))
}

func (b *browser) assert(options any) json.RawMessage {
	b.t.Helper()
	return b.key.Assert(unb64(b.t, object(options)["challenge"]))
}

func (b *browser) setup(code, name string) []any {
	b.t.Helper()
	out := b.call("POST", "/setup/begin", map[string]string{"token": code, "name": name})
	out = b.call("POST", "/setup/finish", map[string]any{"credential": b.register(out["creation_options"])})
	codes, _ := out["recovery_codes"].([]any)
	if len(codes) == 0 || b.cookie == "" {
		b.t.Fatalf("setup left no recovery codes or session: %v", out)
	}
	return codes
}

func (b *browser) login() {
	b.t.Helper()
	out := b.call("POST", "/login/begin", map[string]any{})
	b.call("POST", "/login/finish", map[string]any{"assertion": b.assert(out["assertion_options"])})
	if b.cookie == "" {
		b.t.Fatal("no session after signing in")
	}
}

// approve prepares a privileged action and confirms it with the passkey.
func (b *browser) approve(action string, params any) map[string]any {
	b.t.Helper()
	approval := b.call("POST", "/approvals", map[string]any{"action": action, "params": params, "reason": "test"})
	return b.call("POST", "/approvals/"+approval["id"].(string)+"/complete",
		map[string]any{"assertion": b.assert(approval["assertion_options"])})
}

// stepUp repeats a request with the passkey's answer.
func (b *browser) stepUp(method, path string, in any) (int, map[string]any) {
	b.t.Helper()
	body, err := json.Marshal(in)
	must(b.t, err)
	status, out := b.request(method, path, body, nil)
	if status != http.StatusForbidden || errorCode(out) != "step_up_required" {
		b.t.Fatalf("%s %s asked for no passkey: %d %v", method, path, status, out)
	}
	up := object(out["step_up"])
	return b.request(method, path, body, map[string]string{"X-Warden-Step-Up": up["id"].(string),
		"X-Warden-Assertion": base64.RawURLEncoding.EncodeToString(b.assert(up["assertion_options"]))})
}

// testAgent is a server's agent as far as these tests need one.
type testAgent struct {
	id     string
	cas    []*x509.Certificate // pinned at enrollment
	tls    *tls.Config
	term   uint64 // told at enrollment
	client wardenv1connect.AgentServiceClient
}

func enroll(t *testing.T, h *testHub, installCommand string, hostKeys ...string) *testAgent {
	t.Helper()
	_, after, found := strings.Cut(installCommand, "--token ")
	if !found || !strings.Contains(installCommand, "--ca-fingerprint ") {
		t.Fatalf("install command %q", installCommand)
	}
	token := strings.Fields(after)[0]

	serve := func(handler http.Handler, config *tls.Config, err error) *httptest.Server {
		must(t, err)
		s := httptest.NewUnstartedServer(handler)
		s.TLS, s.EnableHTTP2 = config, true
		s.StartTLS()
		t.Cleanup(func() { s.CloseClientConnections(); s.Close() })
		return s
	}
	enrollConfig, err := h.app.EnrollmentTLS()
	enrollment := serve(h.app.Enrollment(), enrollConfig, err)
	agentConfig, err := h.app.AgentTLS()
	agents := serve(h.app.Agents(), agentConfig, err)

	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, private)
	must(t, err)
	host := &wardenv1.HostInfo{Hostname: "web1", OsId: "ubuntu", OsVersion: "24.04", SshHostKeys: hostKeys, Interfaces: []*wardenv1.NetworkInterface{
		{Name: "eth0", Cidrs: []string{"203.0.113.5/24"}, Kind: wardenv1.NetworkInterface_KIND_PUBLIC}}}
	config, err := pki.EnrollmentClientConfig(h.app.Fingerprint(), "localhost", time.Now)
	must(t, err)
	response, err := wardenv1connect.NewEnrollmentServiceClient(
		&http.Client{Transport: &http.Transport{TLSClientConfig: config, ForceAttemptHTTP2: true, DisableKeepAlives: true}},
		enrollment.URL).Enroll(context.Background(), connect.NewRequest(&wardenv1.EnrollRequest{Token: token, CsrDer: csr,
		Host: host}))
	must(t, err)
	r := response.Msg
	var cas []*x509.Certificate
	for _, der := range r.GetCaChainDer() {
		c, err := x509.ParseCertificate(der)
		must(t, err)
		cas = append(cas, c)
	}
	config, err = pki.AgentClientConfig(tls.Certificate{Certificate: [][]byte{r.GetCertificateDer()}, PrivateKey: private},
		cas, "localhost", time.Now)
	must(t, err)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: config, ForceAttemptHTTP2: true}}
	t.Cleanup(client.CloseIdleConnections)
	a := &testAgent{id: r.GetServerId(), cas: cas, tls: config, term: r.GetTerm(), client: wardenv1connect.NewAgentServiceClient(client, agents.URL)}
	a.connect(t, host)
	return a
}

// connect opens the command stream and waits to be welcomed.
func (a *testAgent) connect(t *testing.T, host *wardenv1.HostInfo) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	stream := a.client.Connect(ctx)
	must(t, stream.Send(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_Hello{Hello: &wardenv1.Hello{
		AgentVersion: "1.0.0", Host: host, Term: 1}}}))
	for {
		m, err := stream.Receive()
		must(t, err)
		if m.GetWelcome() != nil {
			break
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, err := stream.Receive(); err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		_ = stream.CloseRequest()
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("the command stream did not end")
		}
	})
}

// tunnel connects the hub's terminal stream to conn, as the agent connects it
// to sshd.
func (a *testAgent) tunnel(t *testing.T, id string, conn net.Conn) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	stream := a.client.Tunnel(ctx)
	must(t, stream.Send(&wardenv1.TunnelFrame{TunnelId: id}))
	var wg sync.WaitGroup
	wg.Go(func() {
		defer conn.Close()
		for {
			f, err := stream.Receive()
			if err != nil || f.GetClose() {
				return
			}
			if _, err := conn.Write(f.GetData()); err != nil {
				return
			}
		}
	})
	wg.Go(func() {
		buf := make([]byte, 16<<10)
		for {
			n, err := conn.Read(buf)
			if n > 0 && stream.Send(&wardenv1.TunnelFrame{Data: bytes.Clone(buf[:n])}) != nil {
				return
			}
			if err != nil {
				_ = stream.CloseRequest()
				return
			}
		}
	})
	t.Cleanup(func() {
		cancel()
		conn.Close()
		wg.Wait()
	})
}

// at is the same agent dialling another hub with what it pinned at enrollment.
func (a *testAgent) at(t *testing.T, url string) *testAgent {
	t.Helper()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: a.tls, ForceAttemptHTTP2: true}}
	t.Cleanup(client.CloseIdleConnections)
	return &testAgent{id: a.id, cas: a.cas, tls: a.tls, term: a.term, client: wardenv1connect.NewAgentServiceClient(client, url)}
}
