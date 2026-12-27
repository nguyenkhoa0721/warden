package files_test

import (
	"context"
	"crypto/ed25519"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/watch"
	"warden/internal/agent/watch/files"
	"warden/internal/core"
)

func write(t *testing.T, root, p, content string) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func key(t *testing.T, seed byte) (line, fingerprint string) {
	t.Helper()
	s := make([]byte, ed25519.SeedSize)
	s[0] = seed
	k, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(s).Public())
	if err != nil {
		t.Fatal(err)
	}
	return string(ssh.MarshalAuthorizedKey(k)), ssh.FingerprintSHA256(k)
}

func TestCheck(t *testing.T) {
	root := t.TempDir()
	k1, _ := key(t, 1)
	k2, fp2 := key(t, 2)
	write(t, root, "etc/passwd", "bob:x:1000:1000::/home/bob:/bin/sh\n")
	write(t, root, "etc/shadow", "top-secret-hash")
	write(t, root, "home/bob/.ssh/authorized_keys", k1)
	write(t, root, "srv/app/conf", "a")
	write(t, root, "usr/local/bin/tool", "v1")
	fsys, err := watch.OpenFS(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()
	base := &watch.MemoryBaseline{}
	w := &files.Watcher{FS: fsys, Baseline: base, Now: time.Now, Logger: slog.New(slog.DiscardHandler), Extra: []string{"/srv/app"}}
	var got []*wardenv1.Event
	check := func() {
		t.Helper()
		got = nil
		if _, err := w.Check(context.Background(), func(ev *wardenv1.Event) { got = append(got, ev) }); err != nil {
			t.Fatal(err)
		}
	}
	check()
	if len(got) != 0 {
		t.Fatalf("first scan reported %v", got)
	}
	saved, _, _ := base.Load(context.Background(), "files")
	for p, v := range saved {
		if strings.Contains(v, "secret") {
			t.Fatalf("baseline of %s holds contents", p)
		}
	}
	write(t, root, "home/bob/.ssh/authorized_keys", k1+"# c\ngarbage\n"+k2)
	write(t, root, "srv/app/conf", "b")
	write(t, root, "etc/ld.so.preload", "/tmp/x.so")
	os.Remove(filepath.Join(root, "usr/local/bin/tool"))
	os.Symlink("/etc/shadow", filepath.Join(root, "usr/local/bin/link"))
	write(t, root, "var/lib/dpkg/status", "x")
	check()
	byKey := map[string]*wardenv1.Event{}
	for _, ev := range got {
		byKey[ev.Kind+" "+ev.Subject] = ev
	}
	for _, want := range []string{
		core.EventFileChanged + " /home/bob/.ssh/authorized_keys",
		core.EventAuthorizedKeyAdded + " /home/bob/.ssh/authorized_keys",
		core.EventFileChanged + " /srv/app/conf",
		core.EventFileCreated + " /etc/ld.so.preload",
		core.EventFileDeleted + " /usr/local/bin/tool",
		core.EventFileCreated + " /usr/local/bin/link",
	} {
		if byKey[want] == nil {
			t.Errorf("missing %s", want)
		}
	}
	if len(got) != 6 {
		t.Errorf("%d events: %v", len(got), got)
	}
	if ev := byKey[core.EventAuthorizedKeyAdded+" /home/bob/.ssh/authorized_keys"]; ev != nil {
		a := ev.Attributes
		if a[core.AttrFingerprint] != fp2 || a[core.AttrUser] != "bob" || a[core.AttrPackageRun] != "true" || a[core.AttrOldSHA256] == a[core.AttrSHA256] {
			t.Errorf("key event %v", a)
		}
	}
	if ev := byKey[core.EventFileCreated+" /usr/local/bin/link"]; ev != nil && ev.Attributes[core.AttrSHA256] != "" {
		t.Error("symlink was followed")
	}
	check()
	if len(got) != 0 {
		t.Errorf("reported twice: %v", got)
	}
}

func TestVerify(t *testing.T) {
	got := files.ParseVerify("??5??????   /usr/bin/ls\n??5?????? c /etc/ssh/sshd_config\nmissing     /usr/sbin/sshd\n" +
		"missing     /usr/share/doc/x\n.M.......    /usr/bin/y\nS.5....T.  /usr/lib/a b.so\n")
	want := map[string]string{"/usr/bin/ls": "modified", "/usr/sbin/sshd": "missing", "/usr/lib/a b.so": "modified"}
	if len(watch.Diff(want, got)) != 0 {
		t.Fatalf("%v", got)
	}
	fsys, err := watch.OpenFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()
	w := &files.Watcher{FS: fsys, Baseline: &watch.MemoryBaseline{}, Now: time.Now,
		VerifyPackages: func(context.Context) (map[string]string, error) { return got, nil }}
	n := 0
	for range 2 {
		if err := w.Verify(context.Background(), func(*wardenv1.Event) { n++ }); err != nil {
			t.Fatal(err)
		}
	}
	if n != 3 {
		t.Errorf("%d events", n)
	}
}
