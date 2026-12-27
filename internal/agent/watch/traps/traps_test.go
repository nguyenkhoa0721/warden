package traps_test

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/watch"
	"warden/internal/agent/watch/traps"
	"warden/internal/core"
)

func manager(t *testing.T) (*traps.Manager, string, *watch.MemoryBaseline) {
	t.Helper()
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "root"), 0o700)
	fsys, err := watch.OpenFS(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fsys.Close() })
	state := &watch.MemoryBaseline{}
	return &traps.Manager{FS: fsys, State: state, Now: time.Now, Logger: slog.New(slog.DiscardHandler),
		MeshAddr: func() netip.Addr { return netip.MustParseAddr("127.0.0.1") }}, root, state
}

func file(id, path, content string) *wardenv1.Trap {
	return &wardenv1.Trap{Id: id, Kind: &wardenv1.Trap_File{File: &wardenv1.TrapFile{Path: path, Content: []byte(content)}}}
}

func TestFiles(t *testing.T) {
	m, root, _ := manager(t)
	ctx := context.Background()
	mine := filepath.Join(root, "root/passwords.txt")
	theirs := filepath.Join(root, "root/real.txt")
	os.WriteFile(theirs, []byte("real"), 0o600)
	err := m.Set(ctx, []*wardenv1.Trap{file("a", "/root/passwords.txt", "fake"), file("b", "/root/real.txt", "fake")})
	if err == nil || strings.Contains(err.Error(), "real.txt") {
		t.Fatalf("error %v", err)
	}
	if b, _ := os.ReadFile(theirs); string(b) != "real" {
		t.Fatal("existing file overwritten")
	}
	if info, err := os.Stat(mine); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("trap not placed: %v", err)
	}
	if err := m.Set(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(mine); !os.IsNotExist(err) {
		t.Error("trap not removed")
	}
	if _, err := os.Stat(theirs); err != nil {
		t.Error("removed a file it did not write")
	}
	// A trap file someone has since rewritten is theirs.
	if err := m.Set(ctx, []*wardenv1.Trap{file("a", "/root/passwords.txt", "fake")}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(mine, []byte("now important"), 0o600)
	if err := m.Set(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(mine); err != nil {
		t.Error("removed a modified file")
	}
}

func TestLoginsAndPorts(t *testing.T) {
	m, _, _ := manager(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	events := make(chan *wardenv1.Event, 10)
	done := make(chan error)
	go func() { done <- m.Run(ctx, func(ev *wardenv1.Event) { events <- ev }) }()
	defer func() { cancel(); <-done }()
	if err := m.Set(ctx, []*wardenv1.Trap{
		{Id: "u", Kind: &wardenv1.Trap_User{User: &wardenv1.TrapUser{Name: "backup-admin"}}},
		{Id: "k", Kind: &wardenv1.Trap_SshKey{SshKey: &wardenv1.TrapSshKey{Path: "/root/id_x", PrivateKeyPem: []byte("k"), Fingerprint: "SHA256:trap"}}},
		{Id: "p", Kind: &wardenv1.Trap_Port{Port: &wardenv1.TrapPort{Port: uint32(port)}}},
	}); err != nil {
		t.Fatal(err)
	}
	var next func(string)
	next = func(id string) {
		t.Helper()
		select {
		case ev := <-events:
			if ev.Kind != core.EventTrapTouched {
				next(id)
				return
			}
			if ev.Attributes[core.AttrTrapID] != id || ev.Attributes[core.AttrPath] != "" {
				t.Errorf("event %v", ev)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("no event for %s", id)
		}
	}
	// Run may not have taken the emitter yet: connect until it reports.
	for deadline := time.Now().Add(3 * time.Second); len(events) == 0 && time.Now().Before(deadline); {
		c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
		if err != nil {
			t.Fatal(err)
		}
		io.ReadAll(c)
		c.Close()
	}
	next("p")
	filter := m.Filter(func(ev *wardenv1.Event) { events <- ev })
	filter(watch.Info(core.EventLoginFailed, "backup-admin", map[string]string{core.AttrUser: "backup-admin", core.AttrSourceIP: "1.2.3.4"}))
	next("u")
	filter(watch.Info(core.EventLoginSucceeded, "x", map[string]string{core.AttrUser: "x", core.AttrFingerprint: "SHA256:trap"}))
	next("k")
}

func TestPortNeedsMesh(t *testing.T) {
	m, _, _ := manager(t)
	trap := []*wardenv1.Trap{{Id: "p", Kind: &wardenv1.Trap_Port{Port: &wardenv1.TrapPort{Port: 40001}}}}
	for _, addr := range []string{"0.0.0.0", "::", "203.0.113.9"} {
		m.MeshAddr = func() netip.Addr { return netip.MustParseAddr(addr) }
		if err := m.Set(context.Background(), trap); err == nil {
			t.Errorf("listened on %s", addr)
		}
		m.Set(context.Background(), nil)
	}
}
