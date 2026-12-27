//go:build lab

package ha_test

import (
	"context"
	"syscall"
	"testing"
	"time"

	"warden/internal/hub/ha"
	"warden/internal/hub/store"
)

// TestLabFailback hands leadership from A to B and back. A's directory still
// holds what Litestream kept while A was primary, and A's path still holds A's
// old history.
func TestLabFailback(t *testing.T) {
	binary(t)
	ctx := context.Background()
	s3 := newFakeS3(t, keyID, secret)
	write := func(s *store.Store, h hubFiles, n int) store.AuditEntry {
		t.Helper()
		var e store.AuditEntry
		for range n {
			var err error
			if e, err = audit(ctx, s, 200); err != nil {
				t.Fatal(err)
			}
			time.Sleep(100 * time.Millisecond)
		}
		awaitReplicated(t, h, e.Seq, 30*time.Second)
		return e
	}
	// takeOver restores the other hub's replica and installs it in dir.
	takeOver := func(from, dir string) *store.Store {
		t.Helper()
		standby, err := ha.NewStandby(ha.StandbyOptions{Dir: t.TempDir(),
			Source: configure(t, dir, s3Config(s3, from)).ls})
		if err != nil {
			t.Fatal(err)
		}
		if err := standby.Cycle(ctx); err != nil {
			t.Fatal(err)
		}
		if err := standby.Install(ctx, dir); err != nil {
			t.Fatal(err)
		}
		return openHub(t, dir)
	}
	check := func(stage string, s *store.Store, h hubFiles, d *daemon) {
		t.Helper()
		e := write(s, h, 15)
		time.Sleep(3 * time.Second)
		out, err := restore(t, h)
		if err != nil {
			t.Fatalf("%s: restore: %v", stage, err)
		}
		newest, _ := contents(t, out)
		if newest.Seq != e.Seq {
			t.Errorf("%s: restored entry %d, written %d", stage, newest.Seq, e.Seq)
		}
		if ahead, err := h.ls.Diverged(ctx); err != nil || ahead {
			t.Errorf("%s: diverged %v %v", stage, ahead, err)
		}
		if !d.alive() {
			t.Errorf("%s: litestream exited", stage)
		}
		t.Logf("%s: restored up to entry %d of %d", stage, newest.Seq, e.Seq)
	}

	aDir, bDir := t.TempDir(), t.TempDir()
	a := configure(t, aDir, s3Config(s3, "hub-a"))
	sa := openHub(t, aDir)
	d := replicate(t, a.config)
	check("A primary", sa, a, d)
	d.signal(syscall.SIGTERM)
	sa.Close()

	sb := takeOver("hub-a", bDir)
	b := configure(t, bDir, s3Config(s3, "hub-b"))
	d = replicate(t, b.config)
	write(sb, b, 40)
	check("B primary", sb, b, d)
	d.signal(syscall.SIGTERM)
	sb.Close()

	sa = takeOver("hub-b", aDir)
	defer sa.Close()
	d = replicate(t, a.config)
	check("A primary again", sa, a, d)
	// And again after a restart of replication.
	d.signal(syscall.SIGTERM)
	d = replicate(t, a.config)
	check("after a restart", sa, a, d)
	log := d.logs.String()
	t.Log(log[max(0, len(log)-1500):])
}
