//go:build lab

package watch_test

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/watch"
	"warden/internal/agent/watch/accounts"
	"warden/internal/agent/watch/files"
	"warden/internal/agent/watch/jobs"
	"warden/internal/agent/watch/login"
	"warden/internal/agent/watch/ports"
	"warden/internal/agent/watch/process"
	"warden/internal/agent/watch/traps"
	"warden/internal/core"
)

type recorder struct {
	mu   sync.Mutex
	got  []*wardenv1.Event
	more chan struct{}
}

func newRecorder() *recorder { return &recorder{more: make(chan struct{}, 1)} }

func (r *recorder) emit(ev *wardenv1.Event) {
	r.mu.Lock()
	r.got = append(r.got, ev)
	r.mu.Unlock()
	select {
	case r.more <- struct{}{}:
	default:
	}
}

func (r *recorder) wait(t *testing.T, what string, match func(*wardenv1.Event) bool) *wardenv1.Event {
	t.Helper()
	deadline := time.After(20 * time.Second)
	for {
		r.mu.Lock()
		for _, ev := range r.got {
			if match(ev) {
				r.mu.Unlock()
				t.Logf("%s: %s %q %v", what, ev.Kind, ev.Subject, ev.Attributes)
				return ev
			}
		}
		r.mu.Unlock()
		select {
		case <-r.more:
		case <-deadline:
			t.Errorf("no event: %s", what)
			return nil
		}
	}
}

func is(kind, key, sub string) func(*wardenv1.Event) bool {
	return func(ev *wardenv1.Event) bool { return ev.Kind == kind && strings.Contains(ev.Attributes[key], sub) }
}

func run(t *testing.T, w watch.Watcher, emit watch.Emit) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx, emit) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("%s: %v", w.Name(), err)
		}
	})
	time.Sleep(time.Second) // the kernel gives no "now watching" signal
}

func sh(t *testing.T, script string) {
	t.Helper()
	if out, err := exec.Command("/bin/sh", "-c", script).CombinedOutput(); err != nil {
		t.Logf("%s: %v: %s", script, err, out)
	}
}

func start(t *testing.T, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); cmd.Wait() })
}

func hostFS(t *testing.T) *watch.FS {
	f, err := watch.OpenFS("/")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

var logger = slog.New(slog.NewTextHandler(os.Stderr, nil))

func TestLabFiles(t *testing.T) {
	dir := t.TempDir()
	n, err := watch.NewNotifier(hostFS(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("fanotify with file IDs: %v", n.Fanotify())
	n.Close()
	r := newRecorder()
	run(t, &files.Watcher{FS: hostFS(t), Baseline: &watch.MemoryBaseline{}, Now: time.Now, Logger: logger,
		Targets: []files.Target{{Path: dir, Dir: true}}, VerifyEvery: -1}, r.emit)
	sh(t, "echo a > "+dir+"/f; sleep 3")
	if ev := r.wait(t, "created", is(core.EventFileCreated, core.AttrPath, "/f")); ev != nil && ev.Attributes[core.AttrPID] == "" {
		t.Error("no process for the change")
	}
	sh(t, "echo b >> "+dir+"/f; sleep 3")
	r.wait(t, "changed", is(core.EventFileChanged, core.AttrPath, "/f"))
	sh(t, "mkdir "+dir+"/d; sleep 2; echo c > "+dir+"/d/g; sleep 3")
	r.wait(t, "new directory", is(core.EventFileCreated, core.AttrPath, "/d/g"))
	sh(t, "rm "+dir+"/f")
	r.wait(t, "deleted", is(core.EventFileDeleted, core.AttrPath, "/f"))
}

func TestLabTraps(t *testing.T) {
	root := t.TempDir()
	f := hostFS(t)
	m := &traps.Manager{FS: f, State: &watch.MemoryBaseline{}, Now: time.Now, Logger: logger}
	r := newRecorder()
	trap := &wardenv1.Trap{Id: "t1", Kind: &wardenv1.Trap_File{File: &wardenv1.TrapFile{Path: root + "/passwords", Content: []byte("x")}}}
	if err := m.Set(context.Background(), []*wardenv1.Trap{trap}); err != nil {
		t.Fatal(err)
	}
	run(t, m, r.emit)
	os.ReadFile(filepath.Join(root, "passwords")) // the agent's own reads do not count
	time.Sleep(500 * time.Millisecond)
	r.mu.Lock()
	if len(r.got) != 0 {
		t.Errorf("own read reported: %v", r.got)
	}
	r.mu.Unlock()
	start(t, "/bin/sh", "-c", "exec 3<"+root+"/passwords; sleep 5; :")
	ev := r.wait(t, "opened", is(core.EventTrapTouched, core.AttrMethod, "open"))
	if ev != nil && (ev.Attributes[core.AttrPID] == "" || ev.Attributes[core.AttrExecutable] == "") {
		t.Error("process unknown")
	}
	// Removing the trap set deletes the file.
	if err := m.Set(context.Background(), nil); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(root + "/passwords"); !os.IsNotExist(err) {
		t.Error("trap file left behind")
	}
}

func TestLabLogin(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll("/run/sshd", 0o755)
	sh(t, "ssh-keygen -q -t ed25519 -N '' -f "+dir+"/host && ssh-keygen -q -t ed25519 -N '' -f "+dir+"/id && ssh-keygen -q -t ed25519 -N '' -f "+dir+"/other && cp "+dir+"/id.pub "+dir+"/auth && chmod 600 "+dir+"/auth")
	config := "Port 2222\nListenAddress 127.0.0.1\nHostKey " + dir + "/host\nAuthorizedKeysFile " + dir + "/auth\nStrictModes no\nUsePAM yes\nLogLevel VERBOSE\nPidFile " + dir + "/pid\n"
	os.WriteFile(dir+"/config", []byte(config), 0o600)
	r := newRecorder()
	run(t, &login.Watcher{FS: hostFS(t), Cursors: login.FileCursor{Path: dir + "/state/cursor"}, Now: time.Now, Logger: logger}, r.emit)
	start(t, "/usr/sbin/sshd", "-D", "-f", dir+"/config")
	time.Sleep(time.Second)
	ssh := func(key, user string) string {
		return "ssh -p 2222 -i " + dir + "/" + key + " -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o IdentitiesOnly=yes " + user + "@127.0.0.1 true"
	}
	sh(t, ssh("id", "root"))
	sh(t, ssh("other", "root"))
	sh(t, ssh("other", "nobody_here"))
	sh(t, ssh("id", "'x from 6.6.6.6 port 22 ssh2'"))
	sh(t, `logger -t sshd "Accepted password for root from 6.6.6.6 port 1 ssh2"`)
	sh(t, `runuser -u nobody -- logger -t sshd "Accepted password for root from 7.7.7.7 port 1 ssh2"`)
	sh(t, "su -s /bin/sh -c true nobody; sudo -n true")
	ok := r.wait(t, "publickey", is(core.EventLoginSucceeded, core.AttrMethod, "publickey"))
	if ok != nil && !strings.HasPrefix(ok.Attributes[core.AttrFingerprint], "SHA256:") {
		t.Error("no fingerprint")
	}
	r.wait(t, "failed key", is(core.EventLoginFailed, core.AttrFingerprint, "SHA256:"))
	r.wait(t, "invalid user", is(core.EventLoginFailed, core.AttrUser, "nobody_here"))
	r.wait(t, "session end", is(core.EventLoginEnded, core.AttrUser, "root"))
	r.wait(t, "su", is(core.EventLoginSucceeded, core.AttrMethod, "su"))
	r.wait(t, "sudo", is(core.EventSudo, core.AttrCommand, "true"))
	time.Sleep(time.Second)
	r.mu.Lock()
	for _, ev := range r.got {
		if ev.Kind == core.EventLoginFailed {
			t.Logf("failure: %v", ev.Attributes)
		}
		if ip := ev.Attributes[core.AttrSourceIP]; ip == "6.6.6.6" || ip == "7.7.7.7" {
			t.Errorf("forged: %v", ev.Attributes)
		}
	}
	r.mu.Unlock()
}

func address(t *testing.T) netip.Addr {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err == nil && p.Addr().Is4() && !p.Addr().IsLoopback() {
			return p.Addr()
		}
	}
	t.Skip("no address")
	return netip.Addr{}
}

func TestLabProcess(t *testing.T) {
	for _, source := range []process.Source{process.Connector{}, &process.Poller{FS: hostFS(t), Every: time.Second}} {
		ctx, cancel := context.WithCancel(context.Background())
		execs, failed := make(chan int, 256), make(chan error, 1)
		go func() { failed <- source.Run(ctx, execs) }()
		time.Sleep(1500 * time.Millisecond)
		start(t, "/bin/sleep", "3")
		select {
		case pid := <-execs:
			t.Logf("%T saw pid %d", source, pid)
		case err := <-failed:
			if errors.Is(err, syscall.EPROTONOSUPPORT) {
				t.Logf("%T: this kernel has no connector: %v", source, err)
				failed <- nil
				break
			}
			t.Errorf("%T: %v", source, err)
			failed <- err
		case <-time.After(5 * time.Second):
			t.Errorf("%T saw nothing", source)
		}
		cancel()
		select {
		case err := <-failed:
			if err != nil {
				t.Errorf("%T stopped with %v", source, err)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("%T did not stop", source)
		}
	}
	dir, err := os.MkdirTemp("/tmp", "warden-lab-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sh(t, "cp /bin/sleep "+dir+"/napper && cp /bin/dash "+dir+"/nginx")
	at := address(t)
	l, err := net.Listen("tcp", netip.AddrPortFrom(at, 3333).String())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	r := newRecorder()
	run(t, &process.Watcher{FS: hostFS(t), Baseline: &watch.MemoryBaseline{}, Now: time.Now, Logger: logger,
		MiningPorts: []uint16{3333}, SampleEvery: 2 * time.Second}, r.emit)
	start(t, dir+"/napper", "12")
	start(t, dir+"/nginx", "-c", "/bin/sh -c 'sleep 8; :'; :")
	start(t, "/bin/sh", "-c", "sleep 8; :", "x", "--donate-level=1")
	start(t, "/bin/bash", "-c", "exec 3<>/dev/tcp/"+at.String()+"/3333; sleep 8; :")
	r.wait(t, "tmp", is(core.EventProcessSuspicious, core.AttrExecutable, "/napper"))
	r.wait(t, "service shell", is(core.EventProcessShell, core.AttrIndicator, "shell_from_service"))
	r.wait(t, "miner args", is(core.EventMinerIndicator, core.AttrIndicator, "miner_args"))
	r.wait(t, "pool", is(core.EventMinerIndicator, core.AttrIndicator, "pool_connection"))
	// A process that starts after its file is gone shows as deleted.
	sh(t, "cp /bin/sleep "+dir+"/ghost")
	start(t, "/bin/bash", "-c", "exec 9<"+dir+"/ghost; rm "+dir+"/ghost; exec /proc/self/fd/9 8")
	r.wait(t, "deleted", is(core.EventProcessSuspicious, core.AttrExecutable, "/ghost (deleted)"))
}

func TestLabDiffers(t *testing.T) {
	f := hostFS(t)
	r := newRecorder()
	run(t, jobs.New(f, &watch.MemoryBaseline{}, time.Now, logger), r.emit)
	run(t, accounts.New(f, &watch.MemoryBaseline{}, time.Now, logger), r.emit)
	p := ports.New(f, &watch.MemoryBaseline{}, time.Now, logger)
	if err := p.Check(context.Background(), r.emit); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		os.Remove("/etc/cron.d/warden-lab-test")
		exec.Command("/usr/sbin/userdel", "wardenlabu").Run()
	})
	sh(t, "echo '# test' > /etc/cron.d/warden-lab-test")
	r.wait(t, "cron", is(core.EventJobAdded, core.AttrPath, "warden-lab-test"))
	sh(t, "useradd -M wardenlabu && usermod -aG sudo wardenlabu")
	r.wait(t, "user", is(core.EventUserAdded, core.AttrUser, "wardenlabu"))
	r.wait(t, "group", is(core.EventGroupMemberAdded, core.AttrUser, "wardenlabu"))
	l, err := net.Listen("tcp", "127.0.0.1:18765")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := p.Check(context.Background(), r.emit); err != nil {
		t.Fatal(err)
	}
	r.wait(t, "port", is(core.EventPortOpened, core.AttrPort, "18765"))
	mods := process.NewModules(f, &watch.MemoryBaseline{}, time.Now, logger)
	if got, err := mods.Scan(context.Background()); err != nil {
		t.Error(err)
	} else {
		t.Logf("%d modules", len(got))
	}
}

func TestLabVerify(t *testing.T) {
	w := &files.Watcher{FS: hostFS(t), Baseline: &watch.MemoryBaseline{}, Now: time.Now, Logger: logger}
	n := 0
	if err := w.Verify(context.Background(), func(ev *wardenv1.Event) {
		if n++; n <= 5 {
			t.Logf("%s %s", ev.Kind, ev.Subject)
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d differences", n)
}

func TestLabResume(t *testing.T) {
	cursor := login.FileCursor{Path: t.TempDir() + "/cursor"}
	watcher := func() (*recorder, func()) {
		r := newRecorder()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		w := &login.Watcher{FS: hostFS(t), Cursors: cursor, Now: time.Now, Logger: logger}
		go func() { done <- w.Run(ctx, r.emit) }()
		time.Sleep(time.Second)
		return r, func() {
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
	}
	su := is(core.EventLoginSucceeded, core.AttrMethod, "su")
	r, stop := watcher()
	sh(t, "su -s /bin/sh -c true nobody")
	r.wait(t, "live", su)
	stop()
	sh(t, "su -s /bin/sh -c true daemon; sleep 1")
	r, stop = watcher()
	defer stop()
	r.wait(t, "written while stopped", is(core.EventLoginSucceeded, core.AttrUser, "daemon"))
	for _, ev := range r.got {
		if ev.Attributes[core.AttrUser] == "nobody" {
			t.Error("an entry before the cursor was read again")
		}
	}
}

func TestLabIdle(t *testing.T) {
	f := hostFS(t)
	base := &watch.MemoryBaseline{}
	var mu sync.Mutex
	count := 0
	emit := func(*wardenv1.Event) { mu.Lock(); count++; mu.Unlock() }
	for _, w := range []watch.Watcher{
		&login.Watcher{FS: f, Cursors: login.FileCursor{Path: t.TempDir() + "/c"}, Now: time.Now, Logger: logger},
		&files.Watcher{FS: f, Baseline: base, Now: time.Now, Logger: logger, VerifyEvery: -1},
		jobs.New(f, base, time.Now, logger), accounts.New(f, base, time.Now, logger), ports.New(f, base, time.Now, logger),
		&process.Watcher{FS: f, Baseline: base, Now: time.Now, Logger: logger, MiningPorts: []uint16{3333}},
		process.NewModules(f, base, time.Now, logger),
		&traps.Manager{FS: f, State: base, Now: time.Now, Logger: logger},
	} {
		run(t, w, emit)
	}
	cpu := func() time.Duration {
		var u syscall.Rusage
		syscall.Getrusage(syscall.RUSAGE_SELF, &u)
		return time.Duration(u.Utime.Nano() + u.Stime.Nano())
	}
	started := cpu()
	t.Logf("startup: %v CPU", started)
	time.Sleep(2 * time.Minute)
	status, _ := f.ReadProc("/proc/self/status", 4096)
	_, rss, _ := strings.Cut(string(status), "VmRSS:")
	rss, _, _ = strings.Cut(rss, "\n")
	t.Logf("idle: %.3f%% of a core, RSS %s, %d events", float64(cpu()-started)/float64(2*time.Minute)*100, strings.TrimSpace(rss), count)
}
