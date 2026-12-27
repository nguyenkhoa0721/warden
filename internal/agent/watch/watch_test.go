package watch_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/watch"
	"warden/internal/core"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func TestEmitterSanitizes(t *testing.T) {
	var got []*wardenv1.Event
	e := watch.NewEmitter(func(ev *wardenv1.Event) { got = append(got, ev) }, time.Now, 0, 0)
	attrs := map[string]string{"a": "x\x1b[31m\n\u202e\xff", "long": strings.Repeat("é", 2000)}
	for i := range 40 {
		attrs["z"+strings.Repeat("z", i)] = "v"
	}
	e.Emit(watch.Info(core.EventLoginFailed, "bad\x00name", attrs))
	ev := got[0]
	if len(ev.Id) != 36 || ev.Id[14] != '7' || ev.At == nil {
		t.Errorf("id %q at %v", ev.Id, ev.At)
	}
	if ev.Subject != "bad?name" || ev.Attributes["a"] != "x?[31m???" {
		t.Errorf("subject %q, a %q", ev.Subject, ev.Attributes["a"])
	}
	if l := ev.Attributes["long"]; len(l) > core.MaxAttributeBytes || !utf8.ValidString(l) {
		t.Errorf("long attribute has %d bytes", len(l))
	}
	if len(ev.Attributes) != core.MaxAttributes {
		t.Errorf("%d attributes", len(ev.Attributes))
	}
}

func TestEmitterRateLimit(t *testing.T) {
	c := &clock{time.Unix(1000, 0)}
	var got []*wardenv1.Event
	e := watch.NewEmitter(func(ev *wardenv1.Event) { got = append(got, ev) }, c.now, 2, 1)
	for range 10 {
		e.Emit(watch.Info(core.EventLoginFailed, "u", nil))
	}
	e.Emit(watch.Info(core.EventLoginSucceeded, "u", nil))
	if len(got) != 3 {
		t.Fatalf("%d events, want 2 failures and the success", len(got))
	}
	c.t = c.t.Add(time.Minute)
	e.Flush()
	if len(got) != 4 || got[3].Attributes[watch.AttrSuppressed] != "8" || got[3].Kind != core.EventLoginFailed {
		t.Fatalf("summary: %v", got[len(got)-1])
	}
	e.Flush()
	if len(got) != 4 {
		t.Fatal("summary repeated")
	}
}

func TestRedact(t *testing.T) {
	for _, in := range []string{
		"env PASSWORD=hunter2 run", "tool --password hunter2", "curl -H 'Authorization: Bearer hunter2hunter2'",
		"psql postgres://bob:hunter2@db/x", "mysql -u root -phunter2", `API_KEY="hunter2" x`,
	} {
		if out := watch.Redact(in); strings.Contains(out, "hunter2") {
			t.Errorf("Redact(%q) = %q", in, out)
		}
	}
	if in := "ls -la /tmp"; watch.Redact(in) != in {
		t.Error("harmless command changed")
	}
}

func TestFSRefusals(t *testing.T) {
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "secret"), []byte("s"), 0o600)
	root := t.TempDir()
	os.Symlink(filepath.Join(outside, "secret"), filepath.Join(root, "abs"))
	os.Symlink(outside, filepath.Join(root, "dir"))
	if err := syscall.Mkfifo(filepath.Join(root, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := watch.OpenFS(root)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, p := range []string{"/abs", "/dir/secret", "/pipe", "/../" + filepath.Base(outside) + "/secret"} {
		if _, err := f.Read(p, 10); err == nil {
			t.Errorf("Read(%q) succeeded", p)
		}
	}
	s, err := f.State(context.Background(), "/abs")
	if err != nil || s.Type != watch.TypeSymlink || s.SHA256 != "" {
		t.Errorf("symlink state %+v %v", s, err)
	}
	if s, err := f.State(context.Background(), "/pipe"); err != nil || s.Type != watch.TypeOther {
		t.Errorf("fifo state %+v %v", s, err)
	}
}

func TestParseSockets(t *testing.T) {
	table := "  sl  local_address rem_address st\n" +
		"   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 123 1\n" +
		"   1: 0200000A:C000 01020304:0D05 01 00000000:00000000 00:00000000 00000000     0        0 124 1\n"
	got := watch.ParseSockets("tcp", table)
	if len(got) != 2 || got[0].Local.String() != "127.0.0.1:8080" || !got[0].Listening ||
		got[1].Remote.String() != "4.3.2.1:3333" || !got[1].Established {
		t.Fatalf("%+v", got)
	}
}
