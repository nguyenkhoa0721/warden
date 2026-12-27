//go:build lab

// These tests run the real Litestream named by WARDEN_LITESTREAM, as root, in
// their own network and mount namespaces.
package ha_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"warden/internal/hub/ha"
	"warden/internal/hub/store"
)

const (
	binaryEnv = "WARDEN_LITESTREAM"
	writerEnv = "WARDEN_HA_WRITER"
	insideEnv = "WARDEN_HA_NAMESPACED"

	keyID    = "LABKEYID"
	secret   = "lab-secret-0123456789-abcdefghij"
	sealedAt = "lab.password"
	plain    = "correct-horse-battery-staple"
)

func TestMain(m *testing.M) {
	if dir := os.Getenv(writerEnv); dir != "" {
		writer(dir)
		return
	}
	if os.Getenv(binaryEnv) != "" && os.Getuid() == 0 {
		if os.Getenv(insideEnv) == "" {
			cmd := exec.Command("/proc/self/exe", os.Args[1:]...)
			cmd.Env = append(os.Environ(), insideEnv+"=1")
			cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
			cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET | syscall.CLONE_NEWNS, Pdeathsig: syscall.SIGKILL}
			err := cmd.Run()
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				os.Exit(exit.ExitCode())
			}
			if err != nil {
				panic(err)
			}
			return
		}
		lo, err := netlink.LinkByName("lo")
		if err == nil {
			err = netlink.LinkSetUp(lo)
		}
		if err == nil {
			err = syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, "")
		}
		if err != nil {
			panic(err)
		}
	}
	os.Exit(m.Run())
}

func binary(t *testing.T) string {
	t.Helper()
	p := os.Getenv(binaryEnv)
	if p == "" {
		t.Skip(binaryEnv + " is not set")
	}
	return p
}

func masterCipher(t testing.TB, fill byte) *store.Cipher {
	c, err := store.NewCipher("k", bytes.Repeat([]byte{fill}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func openHub(t *testing.T, dir string) *store.Store {
	t.Helper()
	s, err := store.Open(context.Background(), store.Options{Dir: dir, Cipher: masterCipher(t, 1)})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func audit(ctx context.Context, s *store.Store, pad int) (store.AuditEntry, error) {
	return s.AppendAudit(ctx, store.AuditEntry{ActorType: store.ActorHub, Actor: "lab", Action: "write",
		Detail: strings.Repeat("x", pad)})
}

// writer is the hub of the crash test: it commits and reports until killed.
func writer(dir string) {
	ctx := context.Background()
	c, err := store.NewCipher("k", bytes.Repeat([]byte{1}, 32))
	if err != nil {
		panic(err)
	}
	s, err := store.Open(ctx, store.Options{Dir: dir, Cipher: c})
	if err != nil {
		panic(err)
	}
	for range time.Tick(20 * time.Millisecond) {
		e, err := audit(ctx, s, 100)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			continue
		}
		fmt.Printf("%d %d\n", e.Seq, time.Now().UnixNano())
	}
}

// load writes to a hub at a steady rate and remembers the worst write.
type load struct {
	mu      sync.Mutex
	last    int64
	writes  int
	worst   time.Duration
	failure error
	stop    func()
}

func startLoad(t *testing.T, s *store.Store, every time.Duration, pad int) *load {
	l := &load{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(every)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			start := time.Now()
			e, err := audit(context.Background(), s, pad)
			took := time.Since(start)
			l.mu.Lock()
			if err != nil {
				l.failure = err
			} else {
				l.last, l.writes = e.Seq, l.writes+1
			}
			l.worst = max(l.worst, took)
			l.mu.Unlock()
		}
	}()
	l.stop = sync.OnceFunc(func() { cancel(); <-done })
	t.Cleanup(l.stop)
	return l
}

func (l *load) snapshot(t *testing.T) (last int64, writes int, worst time.Duration) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failure != nil {
		t.Fatalf("the hub could not write: %v", l.failure)
	}
	return l.last, l.writes, l.worst
}

type logBuffer struct {
	mu sync.Mutex
	b  []byte
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.b = append(l.b, p...)
	l.b = l.b[max(0, len(l.b)-1<<20):]
	return len(p), nil
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return string(l.b)
}

type daemon struct {
	cmd  *exec.Cmd
	logs *logBuffer
	done chan struct{}
}

// replicate runs what litestream.service runs, with credentials in the
// environment only.
func replicate(t *testing.T, config string) *daemon {
	t.Helper()
	d := &daemon{cmd: exec.Command(binary(t), "replicate", "-config", config), logs: &logBuffer{}, done: make(chan struct{})}
	d.cmd.Env = ha.Environment(keyID, secret)
	d.cmd.Stdout, d.cmd.Stderr = d.logs, d.logs
	d.cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := d.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = d.cmd.Wait(); close(d.done) }()
	t.Cleanup(func() {
		d.signal(syscall.SIGKILL)
		if strings.Contains(d.logs.String(), secret) {
			t.Error("the secret is in Litestream's log")
		}
		if t.Failed() {
			log := d.logs.String()
			t.Log("litestream:\n" + log[max(0, len(log)-4000):])
		}
	})
	return d
}

func (d *daemon) signal(s syscall.Signal) {
	_ = d.cmd.Process.Signal(s)
	select {
	case <-d.done:
	case <-time.After(20 * time.Second):
		_ = d.cmd.Process.Kill()
		<-d.done
	}
}

func (d *daemon) alive() bool {
	select {
	case <-d.done:
		return false
	default:
		return true
	}
}

type hubFiles struct {
	dir, db, config string
	ls              *ha.Litestream
}

func configure(t *testing.T, dir string, c ha.ReplicaConfig) hubFiles {
	t.Helper()
	c.DBPath = filepath.Join(dir, store.CoreFile)
	config := filepath.Join(t.TempDir(), "litestream.yml")
	if err := ha.WriteConfig(config, c); err != nil {
		t.Fatal(err)
	}
	return hubFiles{dir: dir, db: c.DBPath, config: config, ls: &ha.Litestream{Binary: binary(t), ConfigPath: config,
		DBPath: c.DBPath, Env: ha.Environment(keyID, secret), Timeout: time.Minute}}
}

func s3Config(s *fakeS3, path string) ha.ReplicaConfig {
	return ha.ReplicaConfig{Type: "s3", Bucket: "bucket", Path: path, Endpoint: s.url, Region: "us-east-1"}
}

// contents opens a restored file as the standby would and returns the newest
// audit entry.
func contents(t *testing.T, path string) (store.AuditEntry, *store.Store) {
	t.Helper()
	ctx := context.Background()
	if err := store.Verify(ctx, store.CoreDB, path); err != nil {
		t.Fatalf("restored database: %v", err)
	}
	dir := t.TempDir()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, store.CoreFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := store.OpenReadOnly(ctx, store.Options{Dir: dir, Cipher: masterCipher(t, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	page, err := s.AuditLog(ctx, store.PageRequest{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) == 0 {
		return store.AuditEntry{}, s
	}
	return page.Items[0], s
}

func restore(t *testing.T, h hubFiles) (string, error) {
	out := filepath.Join(t.TempDir(), "restored.db")
	return out, h.ls.Restore(context.Background(), out)
}

// awaitReplicated restores until the replica holds entry seq.
func awaitReplicated(t *testing.T, h hubFiles, seq int64, within time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	for {
		out, err := restore(t, h)
		if err == nil {
			if newest, _ := contents(t, out); newest.Seq >= seq {
				return time.Since(start)
			}
		}
		if time.Since(start) > within {
			t.Fatalf("entry %d not replicated within %s: %v", seq, within, err)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func size(path string) int64 {
	var total int64
	_ = filepath.WalkDir(path, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if i, err := d.Info(); err == nil {
				total += i.Size()
			}
		}
		return nil
	})
	return total
}

func shadow(h hubFiles) string {
	return filepath.Join(h.dir, "."+filepath.Base(h.db)+"-litestream")
}

func replicateAndRestore(t *testing.T, h hubFiles, newStandbyAndTest bool) {
	ctx := context.Background()
	s := openHub(t, h.dir)
	t.Cleanup(func() { s.Close() })
	if err := s.SetSecret(ctx, sealedAt, []byte(plain)); err != nil {
		t.Fatal(err)
	}
	d := replicate(t, h.config)
	w := startLoad(t, s, 50*time.Millisecond, 100)
	time.Sleep(8 * time.Second)

	// While writes go on.
	out, err := restore(t, h)
	if err != nil {
		t.Fatalf("restore during writes: %v", err)
	}
	newest, _ := contents(t, out)
	t.Logf("restore during writes: entry %d, %.2fs old", newest.Seq, time.Since(newest.At).Seconds())

	lag := ha.NewLagMonitor(ha.LagOptions{Replica: h.ls,
		Beacon: func(ctx context.Context) error { return s.SetSetting(ctx, "lab.beacon", []byte(time.Now().String())) }})
	started := time.Now()
	r := lag.Check(ctx)
	for range 20 {
		if ahead, err := h.ls.Diverged(ctx); err != nil || ahead {
			t.Errorf("sole writer under load: diverged %v %v", ahead, err)
			break
		}
	}
	if r.Error != "" || r.Behind || r.Lag > 5*time.Second {
		t.Errorf("lag: %+v", r)
	}
	t.Logf("lag monitor: lag %.2fs, ltx listing took %s", r.Lag.Seconds(), time.Since(started).Round(time.Millisecond))

	w.stop()
	last, writes, worst := w.snapshot(t)
	took := awaitReplicated(t, h, last, 20*time.Second)
	t.Logf("%d writes, slowest %s; the last one restorable %s after writing stopped", writes, worst.Round(time.Millisecond), took.Round(time.Millisecond))
	// Idle: the newest file stops advancing, which is why the beacon exists.
	before, err := h.ls.Newest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(6 * time.Second)
	after, err := h.ls.Newest(ctx)
	if err != nil || !after.Equal(before) {
		t.Logf("idle hub: newest moved from %s to %s (%v)", before, after, err)
	} else {
		t.Logf("idle hub: newest unchanged for 6s, age %.1fs", time.Since(after).Seconds())
	}

	out, err = restore(t, h)
	if err != nil {
		t.Fatal(err)
	}
	newest, restored := contents(t, out)
	if newest.Seq != last {
		t.Errorf("restored entry %d, last written %d", newest.Seq, last)
	}
	if got, err := restored.Secret(ctx, sealedAt); err != nil || string(got) != plain {
		t.Errorf("secret with the master key: %q %v", got, err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(plain)) {
		t.Error("the secret is readable in the restored file")
	}
	wrong, err := store.OpenReadOnly(ctx, store.Options{Dir: dirWith(t, raw), Cipher: masterCipher(t, 2)})
	if err != nil {
		t.Fatal(err)
	}
	defer wrong.Close()
	if _, err := wrong.Secret(ctx, sealedAt); !errors.Is(err, store.ErrDecrypt) {
		t.Errorf("secret with another key: %v", err)
	}

	if newStandbyAndTest {
		test, err := ha.NewRestoreTest(ha.RestoreTestOptions{Dir: t.TempDir(), Source: h.ls})
		if err != nil {
			t.Fatal(err)
		}
		if err := test.Once(ctx); err != nil {
			t.Errorf("restore test: %v", err)
		}
		standby, err := ha.NewStandby(ha.StandbyOptions{Dir: t.TempDir(), Source: h.ls})
		if err != nil {
			t.Fatal(err)
		}
		for range 3 {
			if err := standby.Cycle(ctx); err != nil {
				t.Fatalf("standby cycle: %v", err)
			}
		}
		st := standby.Status()
		copyNewest, _ := contents(t, st.CopyPath)
		if copyNewest.Seq != last {
			t.Errorf("standby copy holds %d of %d", copyNewest.Seq, last)
		}
		t.Logf("standby: data time %.1fs old, stale %v", time.Since(st.DataAt).Seconds(), st.Stale)
	}
	t.Logf("sizes: core.db %d, wal %d, litestream directory %d bytes", size(h.db), size(h.db+"-wal"), size(shadow(h)))
	if !d.alive() {
		t.Error("litestream exited")
	}
	for _, level := range []string{"warn", "error"} {
		for line := range strings.Lines(d.logs.String()) {
			if strings.Contains(strings.ToLower(line), "level="+level) {
				t.Log("litestream: " + strings.TrimSpace(line))
			}
		}
	}
}

func dirWith(t *testing.T, core []byte) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, store.CoreFile), core, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLabFileReplica(t *testing.T) {
	binary(t)
	replica := t.TempDir()
	replicateAndRestore(t, configure(t, t.TempDir(), ha.ReplicaConfig{Type: "file", Path: replica}), true)
}

func TestLabS3Replica(t *testing.T) {
	binary(t)
	s3 := newFakeS3(t, keyID, secret)
	h := configure(t, t.TempDir(), s3Config(s3, "hub-a"))
	replicateAndRestore(t, h, true)
	s3.mu.Lock()
	defer s3.mu.Unlock()
	if len(s3.leaks) > 0 {
		t.Errorf("secret sent in %v", s3.leaks)
	}
	t.Logf("S3 requests: %v, objects %d", s3.seen, len(s3.objects))
}

// The command line must never carry credentials.
func TestLabCommandLine(t *testing.T) {
	binary(t)
	h := configure(t, t.TempDir(), ha.ReplicaConfig{Type: "file", Path: t.TempDir()})
	s := openHub(t, h.dir)
	defer s.Close()
	d := replicate(t, h.config)
	time.Sleep(time.Second)
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", d.cmd.Process.Pid))
	if err != nil || bytes.Contains(cmdline, []byte(secret)) || bytes.Contains(cmdline, []byte(keyID)) {
		t.Errorf("command line %q %v", cmdline, err)
	}
	config, err := os.ReadFile(h.config)
	if err != nil || bytes.Contains(config, []byte(secret)) || bytes.Contains(config, []byte(keyID)) {
		t.Errorf("configuration holds credentials (%v)", err)
	}
}

type commit struct {
	seq int64
	at  time.Time
}

func startWriter(t *testing.T, dir string) (*exec.Cmd, func() []commit) {
	t.Helper()
	cmd := exec.Command("/proc/self/exe")
	cmd.Env = append(os.Environ(), writerEnv+"="+dir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var commits []commit
	read := make(chan struct{})
	go func() {
		defer close(read)
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			a, b, _ := strings.Cut(sc.Text(), " ")
			seq, err1 := strconv.ParseInt(a, 10, 64)
			at, err2 := strconv.ParseInt(b, 10, 64)
			if err1 == nil && err2 == nil {
				mu.Lock()
				commits = append(commits, commit{seq, time.Unix(0, at)})
				mu.Unlock()
			}
		}
		_, _ = io.Copy(io.Discard, out)
	}()
	t.Cleanup(func() { _ = cmd.Process.Kill(); <-read; _ = cmd.Wait() })
	return cmd, func() []commit {
		mu.Lock()
		defer mu.Unlock()
		return append([]commit(nil), commits...)
	}
}

// TestLabKill kills the hub and Litestream together during writes and measures
// what a restore from the replica alone is missing.
func TestLabKill(t *testing.T) {
	binary(t)
	s3 := newFakeS3(t, keyID, secret)
	h := configure(t, t.TempDir(), s3Config(s3, "hub-a"))
	openHub(t, h.dir).Close()
	var losses []string
	var worst time.Duration
	for trial := range 6 {
		hub, commits := startWriter(t, h.dir)
		d := replicate(t, h.config)
		// Differing times so that the kill falls at different points of a cycle.
		time.Sleep(5*time.Second + time.Duration(trial)*170*time.Millisecond)
		if len(commits()) == 0 {
			t.Fatal("the writer committed nothing")
		}
		_ = hub.Process.Signal(syscall.SIGKILL)
		_ = d.cmd.Process.Signal(syscall.SIGKILL)
		<-d.done
		time.Sleep(200 * time.Millisecond)
		written := commits()
		last := written[len(written)-1]

		out, err := restore(t, h)
		if err != nil {
			t.Fatalf("trial %d: restore from the replica: %v", trial, err)
		}
		got, _ := contents(t, out)
		var lost time.Duration
		for _, c := range written {
			if c.seq == got.Seq {
				lost = last.at.Sub(c.at)
			}
		}
		if got.Seq < written[0].seq {
			t.Fatalf("trial %d: the replica holds nothing from this run (%d < %d)", trial, got.Seq, written[0].seq)
		}
		worst = max(worst, lost)
		losses = append(losses, fmt.Sprintf("%.2fs (%d writes)", lost.Seconds(), max(0, last.seq-got.Seq)))
	}
	t.Logf("lost with the disk gone: %s; worst %.2fs", strings.Join(losses, ", "), worst.Seconds())
	if worst > 10*time.Second {
		t.Errorf("SPEC 13.3 allows 10 seconds, lost %s", worst)
	}

	// With the disk intact, restarting replication catches the replica up.
	s := openHub(t, h.dir)
	defer s.Close()
	tail, err := audit(context.Background(), s, 1)
	if err != nil {
		t.Fatal(err)
	}
	d := replicate(t, h.config)
	took := awaitReplicated(t, h, tail.Seq, 30*time.Second)
	t.Logf("after a restart everything on disk, up to entry %d, was in the replica within %s", tail.Seq, took.Round(time.Millisecond))
	if !d.alive() {
		t.Error("litestream exited")
	}
}

type labPromoter struct {
	standby *ha.Standby
	dir     string
	store   *store.Store
	cipher  *store.Cipher
}

func (p *labPromoter) Promote(ctx context.Context) (ha.TermStore, error) {
	if err := p.standby.Install(ctx, p.dir); err != nil {
		return nil, err
	}
	s, err := store.Open(ctx, store.Options{Dir: p.dir, Cipher: p.cipher})
	if err != nil {
		return nil, err
	}
	p.store = s
	return s, s.RaiseSequenceFloor(ctx, uint64(time.Now().UnixMicro()))
}

func (p *labPromoter) Abandon(context.Context) {
	if p.store != nil {
		p.store.Close()
	}
	p.standby.Resume()
}

func TestLabTakeover(t *testing.T) {
	binary(t)
	ctx := context.Background()
	s3 := newFakeS3(t, keyID, secret)

	a := configure(t, t.TempDir(), s3Config(s3, "hub-a"))
	sa := openHub(t, a.dir)
	defer sa.Close()
	if err := sa.AdvanceTerm(ctx, 1, "hub-a"); err != nil {
		t.Fatal(err)
	}
	da := replicate(t, a.config)
	wa := startLoad(t, sa, 100*time.Millisecond, 100)
	time.Sleep(5 * time.Second)

	// The standby's own configuration points at the primary's replica.
	bDir := t.TempDir()
	follow := configure(t, bDir, s3Config(s3, "hub-a"))
	standby, err := ha.NewStandby(ha.StandbyOptions{Dir: t.TempDir(), Source: follow.ls})
	if err != nil {
		t.Fatal(err)
	}
	if err := standby.Cycle(ctx); err != nil {
		t.Fatal(err)
	}
	wa.stop()
	last, _, _ := wa.snapshot(t)
	awaitReplicated(t, a, last, 20*time.Second)
	if err := standby.Cycle(ctx); err != nil {
		t.Fatal(err)
	}
	da.signal(syscall.SIGTERM)

	p := &labPromoter{standby: standby, dir: bDir, cipher: masterCipher(t, 1)}
	c, err := ha.NewController(ha.ControllerOptions{Self: "hub-b", StatePath: filepath.Join(t.TempDir(), "ha.json"),
		Initial: ha.RoleStandby, Promoter: p})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.TakeOver(ctx, "owner"); err != nil {
		t.Fatal(err)
	}
	defer p.store.Close()
	if st := c.State(); st.Role != ha.RolePrimary || st.Term != 2 {
		t.Fatalf("state %+v", st)
	}
	oldReplica := s3.keys("hub-a/")

	b := configure(t, bDir, s3Config(s3, "hub-b"))
	db := replicate(t, b.config)
	e, err := audit(ctx, p.store, 1)
	if err != nil {
		t.Fatal(err)
	}
	if e.Seq != last+1 {
		t.Errorf("the new primary continues at %d after %d", e.Seq, last)
	}
	awaitReplicated(t, b, e.Seq, 20*time.Second)
	out, err := restore(t, b)
	if err != nil {
		t.Fatal(err)
	}
	_, restored := contents(t, out)
	if term, holder, err := restored.Term(ctx); err != nil || term != 2 || holder != "hub-b" {
		t.Errorf("term in the new replica: %d %q %v", term, holder, err)
	}
	if now := s3.keys("hub-a/"); fmt.Sprint(now) != fmt.Sprint(oldReplica) {
		t.Errorf("the old replica changed: %d objects, then %d", len(oldReplica), len(now))
	}
	db.signal(syscall.SIGTERM)
}

// TestLabSharedPath shows what two hubs writing one path do to it. It only
// reports: nothing in Litestream prevents the mistake.
func TestLabSharedPath(t *testing.T) {
	binary(t)
	ctx := context.Background()
	s3 := newFakeS3(t, keyID, secret)
	hubs := map[string]hubFiles{}
	stores := map[string]*store.Store{}
	var daemons []*daemon
	for _, name := range []string{"long-lived", "newcomer"} {
		h := configure(t, t.TempDir(), s3Config(s3, "shared"))
		s := openHub(t, h.dir)
		t.Cleanup(func() { s.Close() })
		if err := s.AdvanceTerm(ctx, 1, name); err != nil {
			t.Fatal(err)
		}
		hubs[name], stores[name] = h, s
	}
	write := func(name string, n int) {
		for range n {
			if _, err := audit(ctx, stores[name], 10); err != nil {
				t.Fatal(err)
			}
			time.Sleep(150 * time.Millisecond)
		}
	}
	report := func(stage string) {
		time.Sleep(4 * time.Second)
		out, err := restore(t, hubs["long-lived"])
		s3.mu.Lock()
		clashes := s3.clashes
		s3.mu.Unlock()
		switch {
		case err != nil:
			t.Logf("%s: restore fails: %.300v", stage, err)
		default:
			if err := store.Verify(ctx, store.CoreDB, out); err != nil {
				t.Logf("%s: the restored file is invalid: %v", stage, err)
				break
			}
			newest, s := contents(t, out)
			_, holder, _ := s.Term(ctx)
			t.Logf("%s: restore returns the data of %q up to entry %d; %d objects overwritten", stage, holder, newest.Seq, clashes)
		}
		seen := map[string]bool{}
		for name, h := range hubs {
			ahead, err := h.ls.Diverged(ctx)
			t.Logf("  %s sees a second writer: %v %.200v", name, ahead, err)
			seen[name] = ahead
		}
		if !seen["long-lived"] && !seen["newcomer"] {
			t.Error("neither hub can tell that the path is shared")
		}
		for i, d := range daemons {
			var problems []string
			for line := range strings.Lines(d.logs.String()) {
				if strings.Contains(line, "level=ERROR") || strings.Contains(line, "level=WARN") {
					problems = append(problems, strings.TrimSpace(line))
				}
			}
			t.Logf("  daemon %d alive %v, %d warnings and errors %.600s", i, d.alive(), len(problems), strings.Join(problems, "\n"))
		}
	}
	daemons = append(daemons, replicate(t, hubs["long-lived"].config))
	write("long-lived", 40)
	daemons = append(daemons, replicate(t, hubs["newcomer"].config))
	for range 20 {
		write("long-lived", 1)
		write("newcomer", 1)
	}
	report("newcomer behind")
	write("newcomer", 80)
	report("newcomer ahead")
	write("long-lived", 5)
	report("both again")
}
