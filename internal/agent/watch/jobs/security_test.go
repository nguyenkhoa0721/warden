package jobs_test

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/watch"
	"warden/internal/agent/watch/jobs"
)

// A user leaves thousands of huge sparse files where jobs are looked for.
func TestHugeUserFiles(t *testing.T) {
	root := t.TempDir()
	write := func(p, c string) string {
		full := filepath.Join(root, p)
		os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
		return full
	}
	write("etc/passwd", fmt.Sprintf("eve:x:%d:1::/home/eve:/bin/sh\n", os.Getuid()+1))
	fsys, err := watch.OpenFS(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()
	d := jobs.New(fsys, &watch.MemoryBaseline{}, time.Now, slog.New(slog.DiscardHandler))
	var got []*wardenv1.Event
	emit := func(ev *wardenv1.Event) { got = append(got, ev) }
	if err := d.Check(context.Background(), emit); err != nil {
		t.Fatal(err)
	}
	for i := range 2000 {
		f := write(fmt.Sprintf("home/eve/.config/systemd/user/%04d.service", i), "")
		if err := os.Truncate(f, 256<<20); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/cron.d/evil", "* * * * * root x")
	start := time.Now()
	if err := d.Check(context.Background(), emit); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("scan took %v", took)
	}
	if len(got) != 130 || got[0].Subject != "/etc/cron.d/evil" {
		t.Fatalf("%d events, first %v", len(got), got[0])
	}
	limited := false
	for _, ev := range got[1:] {
		if ev.Attributes["truncated"] == "true" {
			limited = strings.HasSuffix(ev.Subject, "home/eve/.config/systemd/user")
		} else if ev.Attributes["sha256"] != "" {
			t.Fatal("huge file hashed")
		}
	}
	if !limited {
		t.Error("the cap was not reported")
	}
}

// Above the hashing limit a rewrite that restores size and time still shows.
func TestLargeJobRewrite(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "etc/cron.d/big")
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, make([]byte, 2<<20), 0o644)
	at := time.Unix(1_000_000, 0)
	os.Chtimes(p, at, at)
	fsys, err := watch.OpenFS(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()
	before, err := jobs.System(context.Background(), fsys)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(p, []byte(strings.Repeat("x", 2<<20)), 0o644)
	os.Chtimes(p, at, at)
	after, _ := jobs.System(context.Background(), fsys)
	if len(watch.Diff(before, after)) != 1 {
		t.Error("rewrite not noticed")
	}
}
