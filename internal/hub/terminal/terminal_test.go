package terminal

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"warden/internal/hub/auth"
	"warden/internal/hub/ops"
	"warden/internal/hub/store"
)

const origin = "https://hub.test"

func key(t *testing.T) ssh.Signer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// sshd accepts anybody, greets and echoes.
func sshd(t *testing.T, host ssh.Signer) func(context.Context) (io.ReadWriteCloser, error) {
	t.Helper()
	config := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
		return nil, nil
	}}
	config.AddHostKey(host)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			raw, err := l.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer raw.Close()
				conn, channels, requests, err := ssh.NewServerConn(raw, config)
				if err != nil {
					return
				}
				defer conn.Close()
				wg.Go(func() { ssh.DiscardRequests(requests) })
				for offer := range channels {
					channel, requests, err := offer.Accept()
					if err != nil {
						return
					}
					wg.Go(func() {
						for r := range requests {
							r.Reply(true, nil)
							if r.Type == "shell" {
								io.WriteString(channel, "welcome\r\n")
								wg.Go(func() { io.Copy(channel, channel) })
							}
						}
					})
				}
			})
		}
	})
	t.Cleanup(func() { l.Close(); wg.Wait() })
	return func(ctx context.Context) (io.ReadWriteCloser, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", l.Addr().String())
	}
}

type known []ssh.PublicKey

func (k known) HostKeys(context.Context, string) ([]ssh.PublicKey, error) { return k, nil }

type fixture struct {
	t       *testing.T
	m       *Manager
	url     string
	allowed atomic.Bool
	closed  atomic.Int32
}

func setup(t *testing.T, change func(*Config)) *fixture {
	t.Helper()
	f := &fixture{t: t}
	f.allowed.Store(true)
	host := key(t)
	dial := sshd(t, host)
	signer := key(t)
	cfg := Config{Origin: origin, HostKeys: known{host.PublicKey()}, Check: 10 * time.Millisecond,
		Take: func(_ context.Context, _ ops.Actor, id string) (*ops.Terminal, error) {
			if id != "t1" {
				return nil, ops.ErrNotFound
			}
			return &ops.Terminal{ID: id, ServerID: "srv", User: "root", Signer: signer, Dial: dial,
				Close: func() { f.closed.Add(1) }}, nil
		},
		Allowed: func(context.Context, []byte, string) bool { return f.allowed.Load() },
	}
	if change != nil {
		change(&cfg)
	}
	var err error
	if f.m, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /terminal/{id}", func(w http.ResponseWriter, r *http.Request) {
		actor := ops.UserActor("u1", "An", "operator")
		if err := f.m.Serve(w, r, actor, []byte("session")); err != nil {
			var e *ops.Error
			status := http.StatusInternalServerError
			if errors.As(err, &e) {
				status = map[string]int{ops.CodeForbidden: 403, ops.CodeNotFound: 404, ops.CodeInvalid: 400,
					ops.CodeRateLimited: 429, ops.CodeUnavailable: 503}[e.Code]
			}
			http.Error(w, err.Error(), status)
		}
	})
	server := httptest.NewServer(mux)
	f.url = server.URL
	t.Cleanup(func() {
		f.m.Close()
		server.Close()
	})
	return f
}

func (f *fixture) dial(id, from string) (*websocket.Conn, int) {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, res, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(f.url, "http")+"/terminal/"+id,
		&websocket.DialOptions{HTTPHeader: http.Header{"Origin": {from}}})
	if res == nil {
		f.t.Fatal(err)
	}
	return conn, res.StatusCode
}

// closing reads until the socket closes and returns why.
func closing(t *testing.T, conn *websocket.Conn) websocket.CloseError {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		_, _, err := conn.Read(ctx)
		if err != nil {
			var e websocket.CloseError
			if !errors.As(err, &e) {
				t.Fatalf("no close frame: %v", err)
			}
			return e
		}
	}
}

func welcome(t *testing.T, conn *websocket.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var seen string
	for !strings.Contains(seen, "welcome") {
		_, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("no greeting after %q: %v", seen, err)
		}
		seen += string(data)
	}
}

func TestRefusals(t *testing.T) {
	f := setup(t, nil)
	for name, c := range map[string]struct {
		id, origin string
		status     int
	}{
		"foreign origin": {"t1", "https://evil.example", 403},
		"no origin":      {"t1", "", 403},
		"other session":  {"t2", origin, 404},
	} {
		if conn, status := f.dial(c.id, c.origin); conn != nil || status != c.status {
			t.Errorf("%s: %d, want %d", name, status, c.status)
		}
	}
	res, err := http.Get(f.url + "/terminal/t1")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 403 || f.closed.Load() != 0 {
		t.Errorf("a plain request took the session: %d", res.StatusCode)
	}
}

func TestHostKeyMustBeOneTheAgentReported(t *testing.T) {
	for name, c := range map[string]struct {
		keys   known
		reason string
	}{
		"another key": {known{key(t).PublicKey()}, "does not match"},
		"no key":      {nil, "has not reported"},
	} {
		f := setup(t, func(cfg *Config) { cfg.HostKeys = c.keys })
		conn, _ := f.dial("t1", origin)
		e := closing(t, conn)
		if e.Code != websocket.StatusInternalError || !strings.Contains(e.Reason, c.reason) {
			t.Errorf("%s: %v", name, e)
		}
	}
}

func TestSessionEnds(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*Config)
		act    func(*fixture, *websocket.Conn)
		code   websocket.StatusCode
		reason string
	}{
		"idle":  {change: func(c *Config) { c.Idle = 50 * time.Millisecond }, code: websocket.StatusPolicyViolation, reason: "idle"},
		"total": {change: func(c *Config) { c.Total = 50 * time.Millisecond }, code: websocket.StatusPolicyViolation, reason: "maximum"},
		"no longer allowed": {act: func(f *fixture, _ *websocket.Conn) { f.allowed.Store(false) },
			code: websocket.StatusPolicyViolation, reason: "signed out"},
		"logout": {act: func(f *fixture, _ *websocket.Conn) { f.m.EndSession([]byte("session")) },
			code: websocket.StatusPolicyViolation, reason: "signed out"},
		"user": {act: func(f *fixture, _ *websocket.Conn) { f.m.EndUser("u1") },
			code: websocket.StatusPolicyViolation, reason: "signed out"},
		"demotion": {act: func(f *fixture, _ *websocket.Conn) { f.m.EndAll() },
			code: websocket.StatusPolicyViolation, reason: "no longer in charge"},
		"unknown text frame": {act: func(_ *fixture, conn *websocket.Conn) {
			conn.Write(context.Background(), websocket.MessageText, []byte(`{"type":"exec"}`))
		}, code: websocket.StatusNormalClosure},
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t, c.change)
			conn, _ := f.dial("t1", origin)
			welcome(t, conn)
			if c.act != nil {
				c.act(f, conn)
			}
			e := closing(t, conn)
			if e.Code != c.code || !strings.Contains(e.Reason, c.reason) {
				t.Fatalf("closed with %v", e)
			}
			f.m.Close()
			if f.closed.Load() != 1 || f.m.Active() != 0 {
				t.Fatalf("session not released: %d closed, %d active", f.closed.Load(), f.m.Active())
			}
		})
	}
}

func TestLimits(t *testing.T) {
	f := setup(t, func(c *Config) { c.MaxSessions = 1 })
	first, _ := f.dial("t1", origin)
	welcome(t, first)
	if conn, status := f.dial("t1", origin); conn != nil || status != 429 {
		t.Fatalf("second session: %d", status)
	}
	// A frame over the bound ends the session.
	first.Write(context.Background(), websocket.MessageBinary, make([]byte, maxFrame+1))
	closing(t, first)
	f.m.Close()
	if conn, status := f.dial("t1", origin); conn != nil || status != 503 {
		t.Fatalf("after Close: %d", status)
	}
}

func TestRecordingIsEncryptedBoundedAndForOwners(t *testing.T) {
	cipher, err := store.NewCipher("k", bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	recorder := &Recorder{Dir: t.TempDir() + "/rec", Cipher: cipher}
	noted := make(chan string, 1)
	f := setup(t, func(c *Config) {
		c.Recorder = recorder
		c.Recorded = func(_ context.Context, _, path string) error { noted <- path; return nil }
	})
	conn, _ := f.dial("t1", origin)
	welcome(t, conn)
	conn.Close(websocket.StatusNormalClosure, "")
	var path string
	select {
	case path = <-noted:
	case <-time.After(5 * time.Second):
		t.Fatal("recording not noted")
	}
	raw, err := os.ReadFile(path)
	if err != nil || bytes.Contains(raw, []byte("welcome")) {
		t.Fatalf("recording is readable or missing: %v", err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode())
	}
	if _, err := recorder.Read(auth.RoleOperator, "t1"); err == nil {
		t.Fatal("an operator read a recording")
	}
	if plain, err := recorder.Read(auth.RoleOwner, "t1"); err != nil || !bytes.Contains(plain, []byte("welcome")) {
		t.Fatalf("owner read %q: %v", plain, err)
	}
	if _, err := recorder.Read(auth.RoleOwner, "../t1"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a path was accepted: %v", err)
	}

	small := &Recorder{Dir: t.TempDir(), Cipher: cipher, MaxSession: 200, MaxTotal: 400}
	for _, id := range []string{"a", "b", "c", "d"} {
		rec, err := small.Start(id)
		if err != nil {
			t.Fatal(err)
		}
		for range 20 {
			if n, err := rec.Write(make([]byte, 50)); n != 50 || err != nil {
				t.Fatalf("write past the bound: %d %v", n, err)
			}
		}
		if err := rec.Close(); err != nil {
			t.Fatal(err)
		}
	}
	var total int64
	entries, err := os.ReadDir(small.Dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || info.Size() > 200 {
			t.Fatalf("recording too large: %v", err)
		}
		total += info.Size()
	}
	if total > 400 {
		t.Fatalf("recordings take %d bytes", total)
	}
	for _, id := range []string{"", ".", "..", "a/b", ".hidden"} {
		if _, err := small.Start(id); err == nil {
			t.Errorf("session ID %q accepted", id)
		}
	}
}

func FuzzResize(f *testing.F) {
	f.Add([]byte(`{"type":"resize","cols":80,"rows":24}`))
	f.Add([]byte(`{"type":"resize","cols":-1,"rows":1e9}`))
	f.Add([]byte(`{}{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		cols, rows, ok := resize(data)
		if ok && (cols < 1 || cols > maxSize || rows < 1 || rows > maxSize) {
			t.Fatalf("accepted %d by %d", cols, rows)
		}
	})
}
