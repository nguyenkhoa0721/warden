package app

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"warden/internal/hub/alert"
	"warden/internal/hub/ops"
	"warden/internal/signer/client"
)

func TestReplicaLocation(t *testing.T) {
	block := func(replica string) string {
		return "dbs:\n  - path: \"/var/lib/warden-hub/core.db\"\n    replica:\n" + replica
	}
	for name, tc := range map[string]struct{ file, want string }{
		"shipped": {block("      type: \"s3\"\n      path: \"hub-a\"\n      bucket: \"b\" # ours\n      endpoint: https://s3.example\n"), "s3://b/hub-a"},
		"slashes": {block("      bucket: b\n      path: /hub-a/\n"), "s3://b/hub-a"},
		"url":     {block("      url: s3://key:secret@b/hub-a\n"), "s3://b/hub-a"},
		"file":    {block("      type: file\n      path: /srv/replica/\n"), "file:/srv/replica"},
		"nothing": {"dbs: []\n", ""},
		"no path": {block("      type: s3\n      bucket: b\nlogging:\n  path: elsewhere\n"), ""},
	} {
		file := filepath.Join(t.TempDir(), "litestream.yml")
		must(t, os.WriteFile(file, []byte(tc.file), 0o600))
		got, err := ReplicaLocation(file)
		if got != tc.want || (err == nil) != (tc.want != "") {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}

func TestSharedReplicaPathIsRefused(t *testing.T) {
	c := Config{Replica: &twoWriters{}, ReplicaPath: "s3://b/hub-a", Peer: &Peer{ReplicaPath: "s3://b/hub-a"}}
	if err := c.checkReplicaPath(); err == nil || !strings.Contains(err.Error(), "hub-a") {
		t.Fatalf("shared path: %v", err)
	}
	// A standby's configuration names the path it reads.
	c.Standby = true
	must(t, c.checkReplicaPath())
	c.Standby, c.Peer.ReplicaPath = false, ""
	must(t, c.checkReplicaPath())
}

func TestDiskLevels(t *testing.T) {
	const gib = 1 << 30
	for _, tc := range []struct {
		free, total uint64
		want        string
	}{
		{20 * gib, 100 * gib, ""},
		{4 * gib, 100 * gib, "warning"}, // 5 GiB is less than 15%
		{gib / 2, 100 * gib, "danger"},
		{2 * gib, 10 * gib, ""},       // 15% of a small disk is 1.5 GiB
		{gib, 10 * gib, "warning"},    //
		{gib / 4, 10 * gib, "danger"}, // 5% is 0.5 GiB
		{0, 0, ""},
	} {
		if got := ops.DiskLevel(ops.DiskSpace{Free: tc.free, Total: tc.total}); got != tc.want {
			t.Errorf("%d of %d: %q, want %q", tc.free, tc.total, got, tc.want)
		}
	}
}

func TestDirSize(t *testing.T) {
	dir := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(dir, "a", "b"), 0o700))
	must(t, os.WriteFile(filepath.Join(dir, "a", "b", "f"), make([]byte, 100), 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "g"), make([]byte, 11), 0o600))
	if got := dirSize(dir); got != 111 {
		t.Fatalf("%d bytes", got)
	}
}

// twoWriters is a replica whose second writer can be switched on and off.
type twoWriters struct {
	foreign, unreachable atomic.Bool
}

func (*twoWriters) Newest(context.Context) (time.Time, error) { return time.Now(), nil }
func (*twoWriters) Restore(context.Context, string) error     { return errors.New("not restored here") }
func (r *twoWriters) Diverged(context.Context) (bool, error) {
	if r.unreachable.Load() {
		return false, errors.New("unreachable")
	}
	return r.foreign.Load(), nil
}

func TestHubHealthAlerts(t *testing.T) {
	sent := make(chan string, 16)
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 8<<10))
		sent <- string(b)
	}))
	defer receiver.Close()
	replica := &twoWriters{}
	var free atomic.Uint64
	free.Store(50 << 30)
	h := startHub(t, func(c *Config) {
		c.Replica = replica
		c.AlertHTTP = alert.HTTPOptions{Client: receiver.Client()}
		c.Disk = func(string) (ops.DiskSpace, error) {
			return ops.DiskSpace{Free: free.Load(), Total: 100 << 30, Unsent: 3 << 20}, nil
		}
	})
	ctx := context.Background()
	in := h.app.current.integrations
	must(t, in.n.store.SetSecret(ctx, "alerts.webhook_url", []byte(receiver.URL)))
	must(t, in.n.store.SetSecret(ctx, "alerts.webhook_secret", []byte("a-webhook-secret-of-length")))
	in.reload(ctx)
	expect := func(title string) string {
		t.Helper()
		deadline := time.After(10 * time.Second)
		for {
			select {
			case body := <-sent:
				if strings.Contains(body, title) {
					return body
				}
			case <-deadline:
				t.Fatalf("no alert %q", title)
			}
		}
	}
	flagged := func() bool {
		_, err := in.n.store.Setting(ctx, ops.SettingForeignReplica)
		return err == nil
	}

	health := new(replicaHealth)
	replica.foreign.Store(true)
	in.checkReplication(ctx, health)
	in.checkReplication(ctx, health) // twice: once also happens after a restore
	if !flagged() {
		t.Fatal("a second writer went unnoticed")
	}
	expect("same replica path")
	// Not being able to look says nothing.
	replica.foreign.Store(false)
	replica.unreachable.Store(true)
	for range 2 * soleChecks {
		in.checkReplication(ctx, health)
	}
	if !flagged() {
		t.Fatal("cleared without seeing a sole writer")
	}
	replica.unreachable.Store(false)
	for range soleChecks + 1 {
		in.checkReplication(ctx, health)
	}
	if flagged() {
		t.Fatal("still flagged with a sole writer")
	}

	if level := in.checkDisk(""); level != "" {
		t.Fatalf("level %q with room to spare", level)
	}
	free.Store(4 << 30)
	level := in.checkDisk("")
	if body := expect("nearly full"); level != "warning" || !strings.Contains(body, "3 MiB") {
		t.Fatalf("%q: %s", level, body)
	}
	free.Store(1 << 29)
	if level = in.checkDisk(level); level != "danger" {
		t.Fatalf("level %q", level)
	}
	expect("almost full")
}

func TestPeerFileCarriesOnlyAPathItsHubWrites(t *testing.T) {
	got, err := ReplicaLocation("../../../deploy/hub/litestream.yml")
	must(t, err)
	if got != "s3://CHANGE-ME/hub-a" {
		t.Fatalf("the shipped file reads as %q", got)
	}
	socket, _ := startSigner(t)
	keys, err := client.New(socket).PublicKeys(context.Background())
	must(t, err)
	for _, standby := range []bool{false, true} {
		cfg := testConfig(t, socket, io.Discard)
		cfg.Standby, cfg.Replica, cfg.ReplicaPath = standby, &twoWriters{}, got
		_, path, err := Init(context.Background(), cfg, keys)
		must(t, err)
		peer, err := ReadPeer(path)
		must(t, err)
		want := got
		if standby {
			want = ""
		}
		if peer.ReplicaPath != want {
			t.Errorf("standby %v: peer.json says %q", standby, peer.ReplicaPath)
		}
	}
}
