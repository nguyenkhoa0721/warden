//go:build lab

package ha_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"warden/internal/hub/ha"
	"warden/internal/hub/store"
)

// TestLabOutage breaks the replica in several ways while the hub writes, and
// measures what that costs the hub and how soon the monitor says so.
func TestLabOutage(t *testing.T) {
	binary(t)
	const (
		healthy   = 10 * time.Second
		broken    = 75 * time.Second
		threshold = 15 * time.Second
	)
	type setup struct {
		config       ha.ReplicaConfig
		fail, repair func()
	}
	cases := []struct {
		name  string
		setup func(t *testing.T) setup
	}{
		{"s3 errors", func(t *testing.T) setup {
			s := newFakeS3(t, keyID, secret)
			return setup{s3Config(s, "a"), func() { s.set("error") }, func() { s.set("") }}
		}},
		{"credentials refused", func(t *testing.T) setup {
			s := newFakeS3(t, keyID, secret)
			return setup{s3Config(s, "a"), func() { s.set("deny") }, func() { s.set("") }}
		}},
		{"s3 does not answer", func(t *testing.T) setup {
			s := newFakeS3(t, keyID, secret)
			return setup{s3Config(s, "a"), func() { s.set("hang") }, func() { s.set("") }}
		}},
		{"replica disk full", func(t *testing.T) setup {
			dir := t.TempDir()
			if err := syscall.Mount("tmpfs", dir, "tmpfs", 0, "size=8m"); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = syscall.Unmount(dir, syscall.MNT_DETACH) })
			filler := dir + "/filler"
			return setup{ha.ReplicaConfig{Type: "file", Path: dir + "/replica"}, func() {
				f, err := os.Create(filler)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				block := make([]byte, 4096)
				for {
					if _, err := f.Write(block); err != nil {
						return
					}
				}
			}, func() { _ = os.Remove(filler) }}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			env := c.setup(t)
			h := configure(t, t.TempDir(), env.config)
			s := openHub(t, h.dir)
			t.Cleanup(func() { s.Close() })
			d := replicate(t, h.config)

			alerts := make(chan ha.Replication, 16)
			monitor := ha.NewLagMonitor(ha.LagOptions{Replica: h.ls, Threshold: threshold, Interval: 2 * time.Second,
				Beacon:   func(ctx context.Context) error { return s.SetSetting(ctx, "lab.beacon", []byte("x")) },
				OnChange: func(r ha.Replication) { alerts <- r }})
			mctx, stop := context.WithCancel(ctx)
			done := make(chan struct{})
			go func() { monitor.Run(mctx); close(done) }()
			t.Cleanup(func() { stop(); <-done })

			w := startLoad(t, s, 40*time.Millisecond, 2000)
			var walMax, shadowMax int64
			watch := func(span time.Duration) {
				for end := time.Now().Add(span); time.Now().Before(end); time.Sleep(time.Second) {
					walMax = max(walMax, size(h.db+"-wal"))
					shadowMax = max(shadowMax, size(shadow(h)))
				}
			}
			watch(healthy)
			t.Logf("healthy: wal up to %d KiB, litestream directory %d KiB, db %d KiB", walMax>>10, shadowMax>>10, size(h.db)>>10)
			if r := monitor.Status(); r.Behind {
				t.Fatalf("behind before the fault: %+v", r)
			}
			walMax, shadowMax = 0, 0
			env.fail()
			broke := time.Now()
			var alertAfter time.Duration
			var seen ha.Replication
			for time.Since(broke) < broken {
				watch(time.Second)
				select {
				case r := <-alerts:
					if r.Behind && alertAfter == 0 {
						alertAfter, seen = time.Since(broke), r
					}
				default:
				}
			}
			_, writes, worst := w.snapshot(t)
			t.Logf("broken %s: wal up to %d KiB, litestream directory %d KiB, db %d KiB; %d writes, slowest %s; litestream alive %v",
				broken, walMax>>10, shadowMax>>10, size(h.db)>>10, writes, worst.Round(time.Millisecond), d.alive())
			if alertAfter == 0 {
				t.Errorf("no alert with a %s threshold: %+v", threshold, monitor.Status())
			} else {
				t.Logf("alert after %s (threshold %s): lag %.0fs, error %.250q", alertAfter.Round(time.Second), threshold, seen.Lag.Seconds(), seen.Error)
			}
			if strings.Contains(seen.Error, secret) || strings.Contains(seen.Error, keyID+"/") {
				t.Errorf("credentials in the error: %s", seen.Error)
			}
			if worst > time.Second {
				t.Errorf("a write took %s", worst)
			}

			env.repair()
			repaired := time.Now()
			w.stop()
			last, _, _ := w.snapshot(t)
			awaitReplicated(t, h, last, 6*time.Minute)
			t.Logf("repaired: everything restorable after %s; wal %d KiB, litestream directory %d KiB",
				time.Since(repaired).Round(time.Second), size(h.db+"-wal")>>10, size(shadow(h))>>10)
			for r := monitor.Status(); r.Behind; r = monitor.Status() {
				if time.Since(repaired) > 7*time.Minute {
					t.Fatalf("still behind: %+v", r)
				}
				_ = s.SetSetting(ctx, "lab.beacon", []byte("y"))
				time.Sleep(time.Second)
			}
		})
	}
}

// usage reads a process's resident memory and processor time.
func usage(t *testing.T, pid int) (rssKiB, peakKiB int, cpu time.Duration) {
	t.Helper()
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(status)) {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "VmRSS:" {
			rssKiB, _ = strconv.Atoi(f[1])
		}
		if len(f) >= 2 && f[0] == "VmHWM:" {
			peakKiB, _ = strconv.Atoi(f[1])
		}
	}
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
	user, _ := strconv.Atoi(f[11])
	system, _ := strconv.Atoi(f[12])
	return rssKiB, peakKiB, time.Duration(user+system) * 10 * time.Millisecond
}

func TestLabResources(t *testing.T) {
	binary(t)
	s3 := newFakeS3(t, keyID, secret)
	h := configure(t, t.TempDir(), s3Config(s3, "a"))
	s := openHub(t, h.dir)
	defer s.Close()
	d := replicate(t, h.config)
	measure := func(name string, span time.Duration) {
		_, _, before := usage(t, d.cmd.Process.Pid)
		time.Sleep(span)
		rss, peak, after := usage(t, d.cmd.Process.Pid)
		t.Logf("%s: resident %d MiB, peak %d MiB, processor %.2f%% of one core", name, rss>>10, peak>>10,
			100*(after-before).Seconds()/span.Seconds())
	}
	time.Sleep(3 * time.Second)
	measure("no writes", time.Minute)
	for _, rate := range []int{2, 20} {
		w := startLoad(t, s, time.Second/time.Duration(rate), 300)
		measure(fmt.Sprintf("%d writes a second", rate), time.Minute)
		w.stop()
	}
	t.Logf("db %d KiB, wal %d KiB, litestream directory %d KiB, %d objects in the replica",
		size(h.db)>>10, size(h.db+"-wal")>>10, size(shadow(h))>>10, len(s3.keys("a/")))
}

// TestLabOutageDisk measures what an unreachable store costs on the hub's own
// disk, with data that does not compress.
func TestLabOutageDisk(t *testing.T) {
	binary(t)
	s3 := newFakeS3(t, keyID, secret)
	h := configure(t, t.TempDir(), s3Config(s3, "a"))
	s := openHub(t, h.dir)
	defer s.Close()
	d := replicate(t, h.config)
	time.Sleep(3 * time.Second)
	s3.set("error")
	var written int64
	start := time.Now()
	for i := 1; i <= 3; i++ {
		for time.Since(start) < time.Duration(i)*time.Minute {
			noise := make([]byte, 1000)
			_, _ = rand.Read(noise)
			if _, err := s.AppendAudit(context.Background(), store.AuditEntry{ActorType: store.ActorHub,
				Actor: "lab", Action: "write", Detail: hex.EncodeToString(noise)}); err != nil {
				t.Fatal(err)
			}
			written++
			time.Sleep(100 * time.Millisecond)
		}
		t.Logf("after %d min and %d KiB of entries: db %d KiB, wal %d KiB, litestream directory %d KiB, alive %v",
			i, written*2000>>10, size(h.db)>>10, size(h.db+"-wal")>>10, size(shadow(h))>>10, d.alive())
	}
	s3.set("")
}
