package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

func webRule(serverID string) map[string]any {
	return map[string]any{"rules": []any{map[string]any{"id": "web", "name": "web",
		"source": map[string]any{"type": "any"}, "target": map[string]any{"type": "server", "value": serverID},
		"protocol": "tcp", "ports": "443", "path": "ip"}}, "server_ids": []string{}, "mode": "enforce"}
}

func newHostKey(t *testing.T) ssh.Signer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	key, err := ssh.NewSignerFromKey(private)
	must(t, err)
	return key
}

// sshServer answers one connection: it takes certificates of the signer's CA,
// prints a greeting and echoes.
func sshServer(t *testing.T, caLine, principal string, hostKey ssh.Signer) net.Conn {
	t.Helper()
	ca, _, _, _, err := ssh.ParseAuthorizedKey([]byte(caLine))
	must(t, err)
	checker := &ssh.CertChecker{SupportedCriticalOptions: []string{"source-address"}, IsUserAuthority: func(k ssh.PublicKey) bool {
		return string(k.Marshal()) == string(ca.Marshal())
	}}
	// As sshd does with the principals file the installer writes.
	config := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		cert, ok := key.(*ssh.Certificate)
		if !ok || !checker.IsUserAuthority(cert.SignatureKey) {
			return nil, errors.New("not a certificate of the signer")
		}
		return &cert.Permissions, checker.CheckCert(principal, cert)
	}}
	config.AddHostKey(hostKey)
	// A buffered pair: both ends of SSH write their version first.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		raw, err := l.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		conn, channels, requests, err := ssh.NewServerConn(raw, config)
		if err != nil {
			t.Log("ssh server:", err)
			return
		}
		defer conn.Close()
		go ssh.DiscardRequests(requests)
		for offer := range channels {
			if offer.ChannelType() != "session" {
				t.Errorf("the hub asked for a %q channel", offer.ChannelType())
				offer.Reject(ssh.Prohibited, "")
				continue
			}
			channel, requests, err := offer.Accept()
			if err != nil {
				return
			}
			go func() {
				for r := range requests {
					if !slices.Contains([]string{"pty-req", "shell", "window-change"}, r.Type) {
						t.Errorf("the hub asked for %q", r.Type)
					}
					r.Reply(true, nil)
					if r.Type == "shell" {
						io.WriteString(channel, "welcome\r\n")
						go io.Copy(channel, channel)
					}
				}
			}()
		}
	}()
	client, err := net.Dial("tcp", l.Addr().String())
	must(t, err)
	t.Cleanup(func() {
		client.Close()
		l.Close()
		<-done
	})
	return client
}

func (b *browser) dial(ctx context.Context, id string) (*websocket.Conn, int) {
	conn, res, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(b.url, "http")+"/api/v1/terminal/"+id,
		&websocket.DialOptions{Host: testRP, HTTPHeader: http.Header{"Origin": {testOrigin}, "Cookie": {b.cookie}}})
	if err != nil {
		if res == nil {
			b.t.Fatal(err)
		}
		return nil, res.StatusCode
	}
	return conn, res.StatusCode
}

func readUntil(ctx context.Context, t *testing.T, conn *websocket.Conn, want string) {
	t.Helper()
	var seen string
	for !strings.Contains(seen, want) {
		_, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("waiting for %q after %q: %v", want, seen, err)
		}
		seen += string(data)
	}
}

func TestOwnerFromSetupToTerminal(t *testing.T) {
	h := startHub(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	owner := h.browser()

	_, out := owner.request("GET", "/setup", nil, nil)
	if out["needed"] != true {
		t.Fatalf("setup: %v", out)
	}
	recovery := owner.setup(h.code, "An")

	session := owner.call("GET", "/session", nil)
	if object(session["user"])["role"] != "owner" || object(session["hub"])["standby"] != false {
		t.Fatalf("session %v", session)
	}
	owner.call("POST", "/logout", map[string]any{})
	if status, _ := owner.request("GET", "/session", nil, nil); status != http.StatusUnauthorized {
		t.Fatalf("after logout: %d", status)
	}
	owner.login()

	added := owner.call("POST", "/servers", map[string]any{"name": "web1", "group_ids": []string{}})
	hostKey := newHostKey(t)
	agent := enroll(t, h, added["install_command"].(string), string(ssh.MarshalAuthorizedKey(hostKey.PublicKey())))

	result := owner.approve("firewall.apply", webRule(agent.id))
	op := owner.call("GET", "/operations/"+result["operation_id"].(string), nil)
	if op["status"] == "failed" || op["id"] != result["operation_id"] {
		t.Fatalf("operation %v", op)
	}

	status, out := owner.stepUp("POST", "/ai/clients", map[string]any{"name": "claude", "level": "read",
		"tools": []string{}, "server_ids": []string{}})
	if status != http.StatusOK || out["secret"] == "" {
		t.Fatalf("AI client: %d %v", status, out)
	}

	// The terminal.
	opened := owner.approve("terminal.open", map[string]any{"server_id": agent.id, "user": "root"})
	id := opened["terminal_id"].(string)
	keys, err := h.app.signer.PublicKeys(ctx)
	must(t, err)
	agent.tunnel(t, id, sshServer(t, keys.SSHCAAuthorized, agent.id+":root", hostKey))
	conn, status := owner.dial(ctx, id)
	if conn == nil {
		t.Fatalf("terminal refused: %d", status)
	}
	defer conn.CloseNow()
	readUntil(ctx, t, conn, "welcome")
	must(t, conn.Write(ctx, websocket.MessageText, []byte(`{"type":"resize","cols":100,"rows":30}`)))
	must(t, conn.Write(ctx, websocket.MessageBinary, []byte("uptime\n")))
	readUntil(ctx, t, conn, "uptime")
	if again, status := owner.dial(ctx, id); again != nil || status != http.StatusNotFound {
		t.Fatalf("a terminal opened twice: %d", status)
	}
	// Logging out ends it.
	owner.call("POST", "/logout", map[string]any{})
	for err == nil {
		_, _, err = conn.Read(ctx)
	}
	if websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
		t.Fatalf("terminal after logout: %v", err)
	}

	// A second person, added with the owner's approval, can sign in.
	owner.login()
	other := h.browser()
	begun := owner.call("POST", "/passkeys/begin", map[string]string{"name": "Binh", "role": "operator"})
	owner.approve("user.add", map[string]any{"name": "Binh", "role": "operator",
		"registration_token": begun["registration_token"], "registration": other.register(begun["creation_options"])})
	other.login()
	if u := object(other.call("GET", "/session", nil)["user"]); u["name"] != "Binh" || u["role"] != "operator" {
		t.Fatalf("new user %v", u)
	}
	if status, out := other.request("GET", "/audit", nil, nil); status != http.StatusForbidden {
		t.Fatalf("an operator read the audit log: %d %v", status, out)
	}
	if items := other.call("GET", "/passkeys", nil)["items"].([]any); len(items) != 1 {
		t.Fatalf("passkeys %v", items)
	}

	// Recovery replaces the owner's passkey and signs the old one out.
	lost := owner.cookie
	recovered := h.browser()
	begunRecovery := recovered.call("POST", "/login/recovery/begin", map[string]any{"code": recovery[0]})
	recovered.call("POST", "/login/recovery/finish",
		map[string]any{"credential": recovered.register(begunRecovery["creation_options"])})
	owner.cookie = lost
	if status, _ := owner.request("GET", "/session", nil, nil); status != http.StatusUnauthorized {
		t.Fatalf("old session after recovery: %d", status)
	}
	recovered.login()

	for _, secret := range []string{h.code, recovery[0].(string), strings.TrimPrefix(lost, "__Host-warden=")} {
		if strings.Contains(h.logs.String(), secret) {
			t.Fatal("a secret reached the log")
		}
	}
}

func TestEventStreamsAreBounded(t *testing.T) {
	h := startHub(t, func(c *Config) { c.Stream.MaxPerUser = 2 })
	owner := h.browser()
	owner.setup(h.code, "An")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	open := func() *http.Response {
		req, err := http.NewRequestWithContext(ctx, "GET", h.web.URL+"/api/v1/stream", nil)
		must(t, err)
		req.Host = testRP
		req.Header.Set("Cookie", owner.cookie)
		res, err := http.DefaultClient.Do(req)
		must(t, err)
		t.Cleanup(func() { res.Body.Close() })
		return res
	}
	first, second, third := open(), open(), open()
	if first.StatusCode != 200 || second.StatusCode != 200 || third.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("statuses %d %d %d", first.StatusCode, second.StatusCode, third.StatusCode)
	}
	buf := make([]byte, 100)
	_, err := io.ReadAtLeast(first.Body, buf, len(": connected\n\n"))
	must(t, err)
	// A change reaches the page.
	owner.call("POST", "/servers", map[string]any{"name": "web1", "group_ids": []string{}})
	h.app.current.broker.Publish("server", "abc")
	var seen string
	for !strings.Contains(seen, "event: server\ndata: {\"id\":") {
		n, err := first.Body.Read(buf)
		must(t, err)
		seen += string(buf[:n])
	}
	// Shutting down ends the streams.
	h.app.Drain()
	if _, err := io.ReadAll(first.Body); err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
}

func TestDemotionWhileRequestsRun(t *testing.T) {
	h := startHub(t, func(c *Config) {
		c.Limits.PerIP, c.Limits.IPBurst, c.Limits.PerUser, c.Limits.UserBurst = 1e6, 1e6, 1e6, 1e6
	})
	owner := h.browser()
	owner.setup(h.code, "An")
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	started := make(chan struct{}, 4)
	for range 4 {
		wg.Go(func() {
			b := *owner
			for n := 0; ctx.Err() == nil; n++ {
				if status, out := b.request("GET", "/servers", nil, nil); status != 200 {
					t.Errorf("read: %d %v", status, out)
					break
				}
				if status, out := b.request("POST", "/changes", []byte(`{"text":"note"}`), nil); status >= 500 {
					t.Errorf("write: %d %v", status, out)
					break
				}
				if n == 0 {
					started <- struct{}{}
				}
			}
		})
	}
	for range 4 {
		<-started
	}
	must(t, h.app.ctrl.Observe(context.Background(), 99, "hub-b"))
	status, out := owner.request("POST", "/changes", []byte(`{"text":"late"}`), nil)
	cancel()
	wg.Wait()
	if status != http.StatusConflict || errorCode(out) != "standby" {
		t.Fatalf("write on a demoted hub: %d %v", status, out)
	}
	session := owner.call("GET", "/session", nil)
	if object(session["hub"])["standby"] != true {
		t.Fatalf("session %v", session)
	}
}

func TestConfigurationIsRefused(t *testing.T) {
	socket := "/nonexistent.sock"
	for name, change := range map[string]func(*Config){
		"plain http":       func(c *Config) { c.PublicURL = "http://hub.test" },
		"path":             func(c *Config) { c.PublicURL = "https://hub.test/x" },
		"shell characters": func(c *Config) { c.PublicURL = "https://hub.test$(id)" },
		"foreign rp":       func(c *Config) { c.RPID = "other.test" },
		"suffix rp":        func(c *Config) { c.RPID = "ub.test" },
		"relative state":   func(c *Config) { c.StateDir = "state" },
		"short key":        func(c *Config) { c.MasterKey = []byte("short") },
		"hub id":           func(c *Config) { c.HubID = "Hub A" },
		"agent url":        func(c *Config) { c.AgentURL = "http://hub.test:8443" },
		"enroll address":   func(c *Config) { c.EnrollAddr = "a b; rm" },
		"blind standby":    func(c *Config) { c.Standby = true },
		"weak webhook":     func(c *Config) { c.CoolifySecret = "short" },
	} {
		cfg := testConfig(t, socket, io.Discard)
		change(&cfg)
		if err := cfg.validate(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
