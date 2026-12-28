package remediate_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"warden/internal/agent/remediate"
)

type fakeSystemd struct {
	mu    sync.Mutex
	calls []string
	jobs  []remediate.Job
	// states are returned in turn; the last one repeats.
	states  []remediate.UnitState
	stopErr error
}

func (f *fakeSystemd) call(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
}
func (f *fakeSystemd) Stop(_ context.Context, u string) error {
	f.call("stop " + u)
	return f.stopErr
}
func (f *fakeSystemd) Disable(_ context.Context, u string) error { f.call("disable " + u); return nil }
func (f *fakeSystemd) Reload(context.Context) error              { f.call("reload"); return nil }
func (f *fakeSystemd) ResetFailed(context.Context, string) error { return nil }
func (f *fakeSystemd) Start(_ context.Context, u string, j remediate.Job) error {
	f.call("start " + u)
	f.jobs = append(f.jobs, j)
	return nil
}
func (f *fakeSystemd) State(context.Context, string) (remediate.UnitState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.states) == 0 {
		return remediate.UnitState{}, nil
	}
	s := f.states[0]
	if len(f.states) > 1 {
		f.states = f.states[1:]
	}
	return s, nil
}

type env struct {
	auto        []string // what apt installed as a dependency
	root, state string
	sys         *fakeSystemd
	r           *remediate.Remediator
}

func newEnv(t *testing.T, pending ...string) *env {
	t.Helper()
	e := &env{root: t.TempDir(), state: t.TempDir(), sys: &fakeSystemd{}}
	e.write(t, "etc/passwd", fmt.Sprintf("root:x:0:0:root:/root:/bin/bash\nann:x:%d:1000::/home/ann:/bin/sh\n"+
		"twice:x:5:5::/home/a:/bin/sh\ntwice:x:6:6::/home/b:/bin/sh\nslash:x:7:7::/:/bin/sh\n", os.Getuid()), 0o644)
	e.r = remediate.New(remediate.Options{
		Root: e.root, StateDir: e.state, Systemd: e.sys, Poll: time.Millisecond,
		Pending:    func(context.Context) (string, []string, error) { return "apt", pending, nil },
		AutoMarked: func(context.Context, []string) ([]string, error) { return e.auto, nil },
	})
	return e
}

func (e *env) path(p string) string { return filepath.Join(e.root, p) }

func (e *env) write(t *testing.T, p, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(e.path(p)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.path(p), []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func (e *env) link(t *testing.T, target, p string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(e.path(p)), 0o755)
	if err := os.Symlink(target, e.path(p)); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func key(t *testing.T) (line, fp string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))), ssh.FingerprintSHA256(k)
}

func TestRemoveSSHKey(t *testing.T) {
	a, fa := key(t)
	b, _ := key(t)
	e := newEnv(t)
	before := "# header\r\n\n" + b + " keep me\r\ngarbage line\n" + a + " gone\nfrom=\"10.0.0.1\" " + a + "\n" + b + " no newline"
	e.write(t, "home/ann/.ssh/authorized_keys", before, 0o640)
	e.write(t, "home/ann/.ssh/authorized_keys2", a, 0o600)

	report, err := e.r.RemoveSSHKey(context.Background(), "ann", fa)
	if err != nil {
		t.Fatal(err)
	}
	want := "# header\r\n\n" + b + " keep me\r\ngarbage line\n" + b + " no newline"
	if got := read(t, e.path("home/ann/.ssh/authorized_keys")); got != want {
		t.Errorf("file is %q", got)
	}
	if got := read(t, e.path("home/ann/.ssh/authorized_keys2")); got != "" {
		t.Errorf("second file is %q", got)
	}
	info, _ := os.Stat(e.path("home/ann/.ssh/authorized_keys"))
	if info.Mode().Perm() != 0o640 {
		t.Error("mode", info.Mode())
	}
	if len(report.Removed) != 2 || report.Removed[0].Lines != 2 {
		t.Errorf("report %+v", report)
	}
	if got := read(t, filepath.Join(report.Kept, "authorized_keys")); got != a+" gone\nfrom=\"10.0.0.1\" "+a+"\n" {
		t.Errorf("kept %q", got)
	}
	entries, _ := os.ReadDir(e.path("home/ann/.ssh"))
	if len(entries) != 2 {
		t.Error("temporary file left", entries)
	}
}

func TestRemoveSSHKeyRefusals(t *testing.T) {
	a, fa := key(t)
	b, fb := key(t)
	_, other := key(t)
	tests := []struct {
		name, user, fp string
		setup          func(*testing.T, *env)
		file           string // must be left as it was
	}{
		{"bad user", "ann/../root", fa, nil, ""},
		{"bad fingerprint", "ann", "SHA256:short", nil, ""},
		{"unknown user", "bob", fa, nil, ""},
		{"listed twice", "twice", fa, nil, ""},
		{"home is root of the disk", "slash", fa, nil, ""},
		{"no .ssh", "ann", fa, nil, ""},
		{"no such key", "ann", other, func(t *testing.T, e *env) { e.write(t, "home/ann/.ssh/authorized_keys", a+"\n", 0o600) }, "home/ann/.ssh/authorized_keys"},
		{"file is a link", "ann", fa, func(t *testing.T, e *env) {
			e.write(t, "etc/victim", a+"\n"+b+"\n", 0o600)
			e.link(t, e.path("etc/victim"), "home/ann/.ssh/authorized_keys")
		}, "etc/victim"},
		{".ssh is a link", "ann", fa, func(t *testing.T, e *env) {
			e.write(t, "root/.ssh/authorized_keys", a+"\n"+b+"\n", 0o600)
			e.link(t, "../../root/.ssh", "home/ann/.ssh")
		}, "root/.ssh/authorized_keys"},
		{"home is a link", "ann", fa, func(t *testing.T, e *env) {
			e.write(t, "root/.ssh/authorized_keys", a+"\n"+b+"\n", 0o600)
			e.link(t, "../root", "home/ann")
		}, "root/.ssh/authorized_keys"},
		{"second file is a link", "ann", fa, func(t *testing.T, e *env) {
			e.write(t, "home/ann/.ssh/authorized_keys", a+"\n", 0o600)
			e.link(t, "authorized_keys", "home/ann/.ssh/authorized_keys2")
		}, "home/ann/.ssh/authorized_keys"},
		{"hard link", "ann", fa, func(t *testing.T, e *env) {
			e.write(t, "home/ann/.ssh/authorized_keys", a+"\n", 0o600)
			os.Link(e.path("home/ann/.ssh/authorized_keys"), e.path("home/ann/other"))
		}, "home/ann/.ssh/authorized_keys"},
		{"too large", "ann", fa, func(t *testing.T, e *env) {
			e.write(t, "home/ann/.ssh/authorized_keys", a+"\n"+strings.Repeat("#\n", 1<<20), 0o600)
		}, "home/ann/.ssh/authorized_keys"},
		{"root's last key", "root", fa, func(t *testing.T, e *env) {
			e.write(t, "root/.ssh/authorized_keys", "# c\n"+a+"\n", 0o600)
		}, "root/.ssh/authorized_keys"},
		{"root left with a forced command", "root", fa, func(t *testing.T, e *env) {
			e.write(t, "root/.ssh/authorized_keys", a+"\ncommand=\"/bin/false\" "+b+"\n", 0o600)
		}, "root/.ssh/authorized_keys"},
		{"root left with authorized_keys2 only", "root", fa, func(t *testing.T, e *env) {
			e.write(t, "root/.ssh/authorized_keys", a+"\n", 0o600)
			e.write(t, "root/.ssh/authorized_keys2", b+"\n", 0o600)
		}, "root/.ssh/authorized_keys"},
	}
	_ = fb
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t)
			if tt.setup != nil {
				tt.setup(t, e)
			}
			var before string
			if tt.file != "" {
				before = read(t, e.path(tt.file))
			}
			_, err := e.r.RemoveSSHKey(context.Background(), tt.user, tt.fp)
			if !errors.Is(err, remediate.ErrRefused) {
				t.Fatal(err)
			}
			if tt.file != "" && read(t, e.path(tt.file)) != before {
				t.Error("the file changed")
			}
		})
	}
}

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func TestRemoveJob(t *testing.T) {
	const content = "[Service]\nExecStart=/tmp/x\n"
	tests := []struct {
		path  string
		link  string // a symlink to this target instead of a file
		calls []string
	}{
		{path: "/etc/cron.d/x"},
		{path: "/var/spool/cron/crontabs/ann"},
		{path: "/var/spool/cron/atjobs/a0001"},
		{path: "/etc/systemd/system/evil.service", calls: []string{"stop evil.service", "disable evil.service", "reload"}},
		{path: "/usr/local/lib/systemd/system/evil.timer", calls: []string{"stop evil.timer", "disable evil.timer", "reload"}},
		{path: "/etc/systemd/system/evil@.service", calls: []string{"disable evil@.service", "reload"}},
		{path: "/etc/systemd/system/app.service.d/x.conf", calls: []string{"reload"}},
		{path: "/etc/systemd/system/multi-user.target.wants/evil.service", link: "../evil.service", calls: []string{"reload"}},
		{path: "/etc/systemd/system/alias.service", link: "/usr/lib/systemd/system/app.service", calls: []string{"reload"}},
		{path: "/etc/systemd/user/evil.service"},
		{path: "/home/ann/.config/systemd/user/systemd-evil.service"},
		{path: "/home/ann/.config/systemd/user/default.target.wants/evil.service", link: "../evil.service"},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			e := newEnv(t)
			approved := sum(content)
			if tt.link != "" {
				approved = ""
				e.link(t, tt.link, tt.path)
			} else {
				e.write(t, tt.path, content, 0o640)
			}
			report, err := e.r.RemoveJob(context.Background(), tt.path, approved)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(e.path(tt.path)); !os.IsNotExist(err) {
				t.Error("still there")
			}
			meta := read(t, filepath.Join(report.Quarantined, "meta.json"))
			if !strings.Contains(meta, `"original_path":"`+tt.path+`"`) {
				t.Error(meta)
			}
			if tt.link == "" {
				p := filepath.Join(report.Quarantined, "content")
				info, _ := os.Stat(p)
				dir, _ := os.Stat(report.Quarantined)
				if read(t, p) != content || info.Mode().Perm() != 0o600 || dir.Mode().Perm() != 0o700 || !strings.Contains(meta, `"mode":"0640"`) {
					t.Error("quarantine", info.Mode(), dir.Mode(), meta)
				}
			}
			if !slices.Equal(e.sys.calls, tt.calls) {
				t.Errorf("calls %q", e.sys.calls)
			}
		})
	}
}

func TestRemoveJobRefusals(t *testing.T) {
	const content = "x\n"
	paths := []string{
		"etc/cron.d/x", "/etc/cron.d/../passwd", "/etc//cron.d/x", "/etc/cron.d/x\n", "/etc/passwd",
		"/etc/crontab", "/etc/anacrontab", "/usr/lib/systemd/system/evil.service", "/run/systemd/transient/x.service",
		"/etc/cron.d/.placeholder", "/var/spool/cron/atjobs/.SEQ", "/etc/cron.d/sub/x",
		"/etc/systemd/system/evil.sh", "/etc/systemd/system/a/b/c.service", "/etc/systemd/system/x.d/y.txt",
		"/etc/systemd/system/ssh.service", "/etc/systemd/system/sshd@.service", "/etc/systemd/system/ssh.socket",
		"/etc/systemd/system/docker.service", "/etc/systemd/system/warden-agent.service",
		"/etc/systemd/system/warden-agent.service.d/x.conf", "/etc/systemd/system/sshd.service.d/x.conf",
		"/etc/systemd/system/multi-user.target.wants/ssh.service", "/usr/local/lib/systemd/system/systemd-x.timer",
		"/home/bob/.config/systemd/user/x.service", "/home/ann/.ssh/authorized_keys",
	}
	for _, p := range paths {
		e := newEnv(t)
		if strings.HasPrefix(p, "/") && !strings.Contains(p, "..") && p != "/etc/passwd" {
			e.write(t, p, content, 0o644)
		}
		_, err := e.r.RemoveJob(context.Background(), p, sum(content))
		if !errors.Is(err, remediate.ErrRefused) || len(e.sys.calls) != 0 {
			t.Errorf("%q: %v %v", p, err, e.sys.calls)
		}
	}

	tests := []struct {
		name, path, sum string
		setup           func(*testing.T, *env)
	}{
		{"content differs", "/etc/cron.d/x", sum("other"), func(t *testing.T, e *env) { e.write(t, "etc/cron.d/x", content, 0o644) }},
		{"no hash", "/etc/cron.d/x", "", func(t *testing.T, e *env) { e.write(t, "etc/cron.d/x", content, 0o644) }},
		{"became a link", "/etc/cron.d/x", sum(content), func(t *testing.T, e *env) { e.link(t, "/etc/passwd", "etc/cron.d/x") }},
		{"a directory", "/etc/cron.d/x", sum(content), func(t *testing.T, e *env) { os.MkdirAll(e.path("etc/cron.d/x"), 0o755) }},
		{"absent", "/etc/cron.d/x", sum(content), nil},
		{"link to a protected unit", "/etc/systemd/system/x.service", "", func(t *testing.T, e *env) {
			e.link(t, "/usr/lib/systemd/system/ssh.service", "etc/systemd/system/x.service")
		}},
		{"directory is a link", "/home/ann/.config/systemd/user/x.service", sum(content), func(t *testing.T, e *env) {
			e.write(t, "etc/systemd/system/x.service", content, 0o644)
			e.link(t, "../../../etc/systemd/system", "home/ann/.config/systemd/user")
		}},
		{"too large", "/etc/cron.d/x", sum(content), func(t *testing.T, e *env) {
			e.write(t, "etc/cron.d/x", strings.Repeat("x", 1<<20+1), 0o644)
		}},
	}
	for _, tt := range tests {
		e := newEnv(t)
		if tt.setup != nil {
			tt.setup(t, e)
		}
		_, err := e.r.RemoveJob(context.Background(), tt.path, tt.sum)
		if !errors.Is(err, remediate.ErrRefused) || len(e.sys.calls) != 0 {
			t.Errorf("%s: %v %v", tt.name, err, e.sys.calls)
		}
	}
}

// A unit must not be able to stay by refusing to stop.
func TestRemoveJobThatCannotBeStopped(t *testing.T) {
	e := newEnv(t)
	e.sys.stopErr = errors.New("busy")
	e.write(t, "etc/systemd/system/evil.service", "x", 0o644)
	report, err := e.r.RemoveJob(context.Background(), "/etc/systemd/system/evil.service", sum("x"))
	if err == nil || !strings.Contains(err.Error(), "still running") || report.Stopped {
		t.Fatal(err, report)
	}
	if _, err := os.Lstat(e.path("etc/systemd/system/evil.service")); !os.IsNotExist(err) {
		t.Error("still there")
	}
}

func TestRemoveJobDoesNotDisableThroughAlso(t *testing.T) {
	const content = "[Install]\n Also = ssh.service\n"
	e := newEnv(t)
	e.write(t, "etc/systemd/system/evil.service", content, 0o644)
	report, err := e.r.RemoveJob(context.Background(), "/etc/systemd/system/evil.service", sum(content))
	if err != nil || report.Disabled {
		t.Fatal(err, report)
	}
	if slices.ContainsFunc(e.sys.calls, func(c string) bool { return strings.HasPrefix(c, "disable") }) {
		t.Error(e.sys.calls)
	}
}

// Keys that only work from one place, or are on an account nobody can use, are
// no other way in.
func TestRemoveSSHKeyLockOut(t *testing.T) {
	a, fa := key(t)
	b, _ := key(t)
	long := `environment="X=` + strings.Repeat("y", 70<<10) + `" `
	for name, files := range map[string][2]string{
		"only a restricted key stays": {a + `\nfrom="10.0.0.5" ` + b, ""},
		"nobody else has a key":       {"", a},
		"others are restricted":       {`command="/bin/true" ` + b, a},
	} {
		e := newEnv(t)
		user := "ann"
		if files[0] != "" {
			e.write(t, "root/.ssh/authorized_keys", files[0], 0o600)
			user = "root"
		}
		if files[1] != "" {
			e.write(t, "home/ann/.ssh/authorized_keys", files[1], 0o600)
			user = "ann"
		}
		if _, err := e.r.RemoveSSHKey(context.Background(), user, fa); !errors.Is(err, remediate.ErrRefused) {
			t.Error(name, err)
		}
	}
	// A padded copy of the key goes with the plain one.
	e := newEnv(t)
	e.write(t, "root/.ssh/authorized_keys", b, 0o600)
	e.write(t, "home/ann/.ssh/authorized_keys", a+"\n"+long+a+"\n"+b, 0o600)
	if _, err := e.r.RemoveSSHKey(context.Background(), "ann", fa); err != nil {
		t.Fatal(err)
	}
	if got := read(t, e.path("home/ann/.ssh/authorized_keys")); got != b {
		t.Errorf("%d bytes stay", len(got))
	}
}

var (
	activating = remediate.UnitState{Loaded: true, Active: "activating"}
	succeeded  = remediate.UnitState{Loaded: true, Active: "active", Result: "success"}
)

func TestUpdatePackages(t *testing.T) {
	e := newEnv(t, "openssl", "libssl3:i386", "g++", "bad-", "-o=x", "curl")
	e.sys.states = []remediate.UnitState{{}, activating, succeeded}
	report, err := e.r.UpdatePackages(context.Background(), []string{"openssl", "curl", "curl"})
	if err != nil {
		t.Fatal(err)
	}
	argv := e.sys.jobs[0].Argv
	i := slices.Index(argv, "--")
	if argv[0] != "/usr/bin/apt-get" || !slices.Equal(argv[i+1:], []string{"curl", "openssl"}) || !slices.Contains(argv, "--only-upgrade") ||
		!slices.Contains(e.sys.jobs[0].Env, "NEEDRESTART_MODE=l") || e.sys.jobs[0].Timeout <= 0 || len(report.Packages) != 2 {
		t.Errorf("%q %+v", argv, report)
	}

	// Everything pending, after a finished run that is still loaded.
	e.sys.states, e.sys.calls = []remediate.UnitState{succeeded, activating, succeeded}, nil
	report, err = e.r.UpdatePackages(context.Background(), nil)
	if err != nil || !slices.Equal(report.Packages, []string{"curl", "g++", "libssl3:i386", "openssl"}) {
		t.Fatal(err, report.Packages)
	}
	if e.sys.calls[0] != "stop "+remediate.UpdateUnit {
		t.Error(e.sys.calls)
	}
}

// An upgrade must not turn a dependency into a package the person installed.
func TestUpdatePackagesKeepsAutoMark(t *testing.T) {
	e := newEnv(t, "curl", "libssl3")
	e.auto = []string{"libssl3", "unasked"}
	e.sys.states = []remediate.UnitState{{}, succeeded}
	if _, err := e.r.UpdatePackages(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if then := e.sys.jobs[0].Then; !slices.Equal(then, []string{"/usr/bin/apt-mark", "auto", "--", "libssl3"}) {
		t.Errorf("%q", then)
	}
}

func TestUpdatePackagesRefusals(t *testing.T) {
	for _, names := range [][]string{
		{"nginx"}, {"openssl", "nginx"}, {"bad-"}, {"-o=APT::x"}, {"openssl=1.0"}, {"open ssl"}, {""}, {"openssl/sid"}, {"./x.deb"},
	} {
		e := newEnv(t, "openssl", "bad-")
		_, err := e.r.UpdatePackages(context.Background(), names)
		if !errors.Is(err, remediate.ErrRefused) || len(e.sys.jobs) != 0 {
			t.Errorf("%q: %v", names, err)
		}
	}
	e := newEnv(t, "openssl")
	e.sys.states = []remediate.UnitState{activating}
	if _, err := e.r.UpdatePackages(context.Background(), nil); !errors.Is(err, remediate.ErrBusy) || len(e.sys.jobs) != 0 {
		t.Error("running unit:", err)
	}
	e = newEnv(t)
	if report, err := e.r.UpdatePackages(context.Background(), nil); err != nil || len(e.sys.jobs) != 0 || report.Note == "" {
		t.Error("nothing pending:", report, err)
	}
}

func TestUpdatePackagesOutcome(t *testing.T) {
	for name, last := range map[string]remediate.UnitState{
		"failed":  {Loaded: true, Active: "failed", Result: "exit-code"},
		"timeout": {Loaded: true, Active: "failed", Result: "timeout"},
		"gone":    {},
	} {
		e := newEnv(t, "openssl")
		e.sys.states = []remediate.UnitState{{}, activating, last}
		if _, err := e.r.UpdatePackages(context.Background(), nil); err == nil {
			t.Error(name, "succeeded")
		}
	}
}
