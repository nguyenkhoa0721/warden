package respond

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/dockerapi"
)

var (
	appID     = strings.Repeat("a", 64)
	coolifyID = strings.Repeat("c", 64)
)

type fakeDocker struct {
	calls  []string
	paused map[string]string // further containers and their state
}

func (f *fakeDocker) get(id string) (dockerapi.Container, error) {
	switch id {
	case appID, "app":
		return dockerapi.Container{ID: appID, Name: "app", Image: "nginx", State: "running"}, nil
	case coolifyID, "coolify-db":
		return dockerapi.Container{ID: coolifyID, Name: "coolify-db", Image: "postgres", State: "running"}, nil
	case "helper":
		return dockerapi.Container{ID: "h", Name: "x", Image: "ghcr.io/coollabsio/coolify-helper:1", State: "running"}, nil
	}
	if id == strings.Repeat("e", 64) {
		return dockerapi.Container{}, dockerapi.ErrUnavailable
	}
	if f.paused[id] != "" {
		return dockerapi.Container{ID: id, Name: id[:1], State: f.paused[id]}, nil
	}
	return dockerapi.Container{}, dockerapi.ErrNotFound
}

func (f *fakeDocker) Containers(context.Context) ([]dockerapi.Container, error) {
	c, _ := f.get("app")
	return []dockerapi.Container{c}, nil
}
func (f *fakeDocker) Inspect(_ context.Context, id string) (dockerapi.Container, error) {
	return f.get(id)
}
func (f *fakeDocker) Pause(_ context.Context, id string) error {
	if _, ok := f.paused[id]; ok {
		f.paused[id] = "paused"
	}
	f.calls = append(f.calls, "pause "+id)
	return nil
}
func (f *fakeDocker) Unpause(_ context.Context, id string) error {
	if _, ok := f.paused[id]; ok {
		f.paused[id] = "running"
	}
	f.calls = append(f.calls, "unpause "+id)
	return nil
}

type fakeUnits struct {
	cgroups   map[string]string
	restarted []string
}

func (f *fakeUnits) ControlGroup(_ context.Context, u string) (string, error) {
	if c, ok := f.cgroups[u]; ok {
		return c, nil
	}
	return "", errors.New("no such unit")
}
func (f *fakeUnits) Restart(_ context.Context, u string) error {
	f.restarted = append(f.restarted, u)
	return nil
}

// history keeps the state as bytes, as a file would.
type history struct {
	data []byte
	err  error
}

func (h *history) Load() (s FreezeState, err error) {
	if h.data != nil {
		err = json.Unmarshal(h.data, &s)
	}
	return s, err
}

func (h *history) Save(s FreezeState) error {
	if h.err != nil {
		return h.err
	}
	var err error
	h.data, err = json.Marshal(s)
	return err
}

type host struct {
	t       testing.TB
	root    string
	signals []string
	docker  *fakeDocker
	units   *fakeUnits
	history *history
	now     time.Time
	r       *Responder
	events  []*wardenv1.Event
}

const (
	auto     = wardenv1.CommandClass_COMMAND_CLASS_AUTOMATIC
	approved = wardenv1.CommandClass_COMMAND_CLASS_APPROVED
)

type handle struct {
	h   *host
	pid int
}

func (p handle) Signal(s syscall.Signal) error {
	p.h.signals = append(p.h.signals, fmt.Sprintf("%d %d", p.pid, s))
	return nil
}
func (handle) Close() error { return nil }

func (h *host) write(path, content string) {
	h.t.Helper()
	full := filepath.Join(h.root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

func (h *host) cgroup(path string, pids ...int) {
	var s []string
	for _, p := range pids {
		s = append(s, strconv.Itoa(p))
	}
	h.write("sys/fs/cgroup"+path+"/cgroup.procs", strings.Join(s, "\n"))
	h.write("sys/fs/cgroup"+path+"/cgroup.freeze", "0")
}

func (h *host) process(pid, ppid, flags int, exe, cgroup string) {
	dir := "proc/" + strconv.Itoa(pid) + "/"
	h.write(dir+"stat", fmt.Sprintf("%d (p) S %d 1 1 0 -1 %d 0 0 0 0 1 1 0 0 20 0 1 0 %d 1 1 0\n", pid, ppid, flags, pid*10))
	h.write(dir+"cgroup", "0::"+cgroup+"\n")
	if exe != "" {
		if err := os.Symlink(exe, filepath.Join(h.root, dir+"exe")); err != nil {
			h.t.Fatal(err)
		}
	}
}

func ref(pid int) *wardenv1.ProcessRef {
	return &wardenv1.ProcessRef{Pid: uint32(pid), StartTimeTicks: uint64(pid * 10)}
}

func proc(pid int) *wardenv1.WorkloadRef {
	return &wardenv1.WorkloadRef{Target: &wardenv1.WorkloadRef_Process{Process: ref(pid)}}
}
func container(id string) *wardenv1.WorkloadRef {
	return &wardenv1.WorkloadRef{Target: &wardenv1.WorkloadRef_ContainerId{ContainerId: id}}
}
func unit(u string) *wardenv1.WorkloadRef {
	return &wardenv1.WorkloadRef{Target: &wardenv1.WorkloadRef_SystemdUnit{SystemdUnit: u}}
}

func newHost(t testing.TB) *host {
	h := &host{t: t, root: t.TempDir(), docker: &fakeDocker{}, history: &history{}, now: time.Unix(100_000, 0)}
	h.units = &fakeUnits{cgroups: map[string]string{}}
	h.r = h.start()
	h.process(500, 1, 0, "/opt/agent", "/system.slice/warden-agent.service")
	h.cgroup("/system.slice/warden-agent.service", 500)
	return h
}

// start is an agent starting up on the host, with what is on disk.
func (h *host) start() *Responder {
	r := New(Options{
		Root: h.root, Containers: h.docker, Units: h.units, History: h.history,
		RestartAllowlist: []string{"crowdsec.service"}, SelfPID: 500,
		Now:  func() time.Time { return h.now },
		Emit: func(e *wardenv1.Event) error { h.events = append(h.events, e); return nil },
		Pin: func(pid int) (Handle, error) {
			if pid == 999 {
				return nil, syscall.ESRCH
			}
			return handle{h, pid}, nil
		},
	})
	// Fixture programs are what their links say.
	r.genuine = func(int, string) (bool, error) { return true, nil }
	return r
}

func TestRefusals(t *testing.T) {
	h := newHost(t)
	const scope = "/user.slice/user-0.slice/session-1.scope"
	docker := func(id string) string { return "/system.slice/docker-" + id + ".scope" }
	h.process(1, 0, 0, "/usr/lib/systemd/systemd", "/init.scope")
	h.process(10, 2, 0, "", "/")
	h.process(11, 1, 0x00200000, "", "/")
	h.process(20, 1, 0, "/usr/sbin/sshd", scope)
	h.process(21, 1, 0, "/usr/sbin/sshd (deleted)", scope)
	h.process(22, 1, 0, "/usr/bin/x", "/system.slice/ssh.service")
	h.process(23, 1, 0, "/usr/bin/dockerd", "/system.slice/other.service")
	h.process(24, 1, 0, "/usr/bin/x", "/system.slice/containerd.service")
	h.process(25, 1, 0, "/usr/bin/x", "/system.slice/systemd-journald.service")
	h.process(26, 1, 0, "/usr/bin/x", "/system.slice/warden-agent.service")
	h.process(27, 1, 0, "/usr/lib/systemd/systemd", "/user.slice/user-0.slice/user@0.service/init.scope")
	h.process(28, 1, 0, "/usr/bin/postgres", docker(coolifyID))
	h.process(29, 1, 0, "/usr/bin/x", docker(strings.Repeat("e", 64))) // Docker cannot say
	h.process(30, 1, 0, "", scope)                                     // zombie

	for _, pid := range []int{1, 10, 11, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 500} {
		if _, err := h.r.Freeze(context.Background(), proc(pid), auto); !errors.Is(err, ErrProtected) && !errors.Is(err, ErrStale) {
			t.Errorf("freeze %d: %v", pid, err)
		}
		if err := h.r.Kill(context.Background(), ref(pid)); !errors.Is(err, ErrProtected) && !errors.Is(err, ErrStale) {
			t.Errorf("kill %d: %v", pid, err)
		}
	}
	for _, c := range []string{"coolify-db", coolifyID, "helper"} {
		if _, err := h.r.Freeze(context.Background(), container(c), auto); !errors.Is(err, ErrProtected) {
			t.Errorf("container %s: %v", c, err)
		}
	}
	h.cgroup("/system.slice/innocent.service", 23)
	h.units.cgroups["innocent.service"] = "/system.slice/innocent.service"
	h.units.cgroups["alias.service"] = "/system.slice/ssh.service"
	h.units.cgroups["root.service"] = "/"
	for _, u := range []string{
		"ssh.service", "sshd.service", "ssh@1.service", "docker.service", "containerd.service",
		"systemd-logind.service", "dbus.service", "warden-agent.service", "init.scope",
		"user@0.service", "session-3.scope", "docker-" + appID + ".scope",
		"innocent.service", "alias.service", "root.service", "system.slice", "../x.service", "-.service", "",
	} {
		if m, err := h.r.Freeze(context.Background(), unit(u), auto); err == nil {
			t.Errorf("unit %q frozen with %s", u, m)
		}
	}
	if len(h.signals)+len(h.docker.calls) != 0 || h.history.data != nil {
		t.Fatal("something was done:", h.signals, h.docker.calls, string(h.history.data))
	}
}

func TestStaleAndInvalid(t *testing.T) {
	h := newHost(t)
	h.process(40, 1, 0, "/tmp/m", "/system.slice/cron.service")
	ctx := context.Background()
	recycled := &wardenv1.ProcessRef{Pid: 40, StartTimeTicks: 7}
	if err := h.r.Kill(ctx, recycled); !errors.Is(err, ErrStale) {
		t.Error(err)
	}
	if err := h.r.Kill(ctx, ref(999)); !errors.Is(err, ErrStale) {
		t.Error(err)
	}
	for _, p := range []*wardenv1.ProcessRef{nil, {Pid: 40}, {StartTimeTicks: 1}} {
		if err := h.r.Kill(ctx, p); !errors.Is(err, ErrInvalid) {
			t.Error(err)
		}
	}
	if _, err := h.r.Freeze(ctx, nil, auto); !errors.Is(err, ErrInvalid) {
		t.Error(err)
	}
	if len(h.signals) != 0 {
		t.Fatal(h.signals)
	}
}

func TestFreezeMethods(t *testing.T) {
	h := newHost(t)
	ctx := context.Background()
	const shared, lone, job = "/system.slice/cron.service", "/system.slice/miner.service", "/system.slice/job.service"
	h.process(40, 1, 0, "/tmp/m", shared)
	h.process(41, 1, 0, "/usr/sbin/cron", shared)
	h.cgroup(shared, 40, 41)
	h.process(50, 1, 0, "/tmp/m", lone)
	h.cgroup(lone, 50)
	h.cgroup(job)
	h.units.cgroups["job.service"] = job
	freezeFile := func(c string) string {
		b, _ := os.ReadFile(filepath.Join(h.root, "sys/fs/cgroup"+c+"/cgroup.freeze"))
		return string(b)
	}
	check := func(w *wardenv1.WorkloadRef, want Method) {
		t.Helper()
		if m, err := h.r.Freeze(ctx, w, auto); err != nil || m != want {
			t.Fatal(m, err)
		}
	}
	check(proc(40), MethodSigstop)
	check(proc(50), MethodCgroupFreeze)
	check(container("app"), MethodDockerPause)
	if freezeFile(lone) != "1" || freezeFile(shared) != "0" {
		t.Fatal("wrong cgroup frozen")
	}
	if _, err := h.r.Freeze(ctx, unit("job.service"), auto); !errors.Is(err, ErrRateLimited) {
		t.Fatal(err)
	}
	check(proc(50), MethodCgroupFreeze) // already frozen: free
	h.now = h.now.Add(time.Hour)
	check(unit("job.service"), MethodCgroupFreeze)
	for _, w := range []*wardenv1.WorkloadRef{proc(40), proc(50), unit("job.service")} {
		if err := h.r.Unfreeze(ctx, w); err != nil {
			t.Fatal(err)
		}
	}
	if freezeFile(lone) != "0" || freezeFile(job) != "0" {
		t.Fatal("still frozen")
	}
	want := fmt.Sprintf("40 %d,40 %d,50 %d", syscall.SIGSTOP, syscall.SIGCONT, syscall.SIGCONT)
	if got := strings.Join(h.signals, ","); got != want {
		t.Fatal(got)
	}
	if err := h.r.Kill(ctx, ref(40)); err != nil {
		t.Fatal(err)
	}
}

func TestFreezeFailsClosedWithoutHistory(t *testing.T) {
	h := newHost(t)
	h.history.err = errors.New("disk")
	if _, err := h.r.Freeze(context.Background(), container("app"), auto); err == nil || len(h.docker.calls) != 0 {
		t.Fatal(err, h.docker.calls)
	}
}

func TestRestartAllowlist(t *testing.T) {
	h := newHost(t)
	for _, u := range []string{"ssh.service", "crowdsec", "crowdsec.service;x", ""} {
		if err := h.r.RestartUnit(context.Background(), u); !errors.Is(err, ErrNotAllowed) {
			t.Error(u, err)
		}
	}
	if err := h.r.RestartUnit(context.Background(), "crowdsec.service"); err != nil || len(h.units.restarted) != 1 {
		t.Fatal(err, h.units.restarted)
	}
}

func TestSnapshot(t *testing.T) {
	h := newHost(t)
	const s = "Zq9xK2vLm"
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	authorized := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	h.write("etc/passwd", "root:x:0:0::/root:/bin/bash\n")
	h.write("root/.ssh/authorized_keys", `environment="API_TOKEN=`+s+`",command="run --password `+s+`" `+authorized+" me@host\n-----BEGIN OPENSSH PRIVATE KEY-----\n"+s+"\n")
	h.write("root/.ssh/id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\n"+s+"\n")
	h.write("etc/crontab", "SHELL=/bin/sh\nWHATEVER="+s+"\n* * * * * root TOKEN="+s+" run\n-----BEGIN PRIVATE KEY-----\n"+s+"\n-----END PRIVATE KEY-----\n")
	h.write("etc/systemd/system/x.service", "[Service]\nEnvironment=A="+s+"\nExecStart=/bin/x --password \\\n "+s+"\n")
	h.process(60, 1, 0, "/tmp/m", "/system.slice/x.service")
	h.write("proc/60/cmdline", "m\x00--token="+s+"\x00")
	h.write("proc/60/environ", "K="+s)
	h.write("proc/modules", "evil 1 0 - Live 0x0\n")
	h.write("run/systemd/sessions/1", "USER=root\nREMOTE_HOST=203.0.113.9\n")
	h.write("proc/net/tcp", "h\n0: 00000000:0016 00000000:0000 0A 0:0 0:0 0 0 0 111 1\n")
	// A planted link must not be followed.
	h.write("secret", s+"\n")
	if err := os.MkdirAll(filepath.Join(h.root, "etc/cron.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(h.root, "secret"), filepath.Join(h.root, "etc/cron.d/link")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(h.root, "etc/cron.d/pipe"), 0o644); err != nil {
		t.Fatal(err)
	}

	data, err := h.r.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), s) {
		t.Fatalf("secret in snapshot: %s", data)
	}
	var got Snapshot
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Processes) != 2 || len(got.Connections) != 1 || len(got.Sessions) != 1 || len(got.Cron) != 2 ||
		len(got.Units) != 1 || len(got.Keys) != 1 || len(got.Modules) != 1 || len(got.Containers) != 1 || len(got.Errors) != 0 {
		t.Fatalf("%s", data)
	}
	if got.Keys[0].Fingerprint != ssh.FingerprintSHA256(sshPub) || got.Keys[0].Comment != "me@host" {
		t.Fatal(got.Keys[0])
	}
}

func TestSnapshotFits(t *testing.T) {
	s := &Snapshot{}
	for range 1000 {
		s.Processes = append(s.Processes, SnapshotProcess{Command: strings.Repeat("x", 200)})
	}
	s.Modules = []string{"a"}
	data, err := marshalBounded(s, 20_000)
	if err != nil || len(data) > 20_000 || len(s.Modules) != 1 || len(s.Truncated) != 1 {
		t.Fatal(len(data), err, s.Truncated)
	}
}

func TestNamesAUserChoosesGiveNoImmunity(t *testing.T) {
	h := newHost(t)
	user := "/user.slice/user-1000.slice/user@1000.service/app.slice/"
	for i, cgroup := range []string{
		user + "sshd.service",
		user + "warden-agent.service",
		user + "networking.service",
		user + "docker-" + strings.Repeat("9", 64) + ".scope",
		user + "docker-" + strings.Repeat("e", 64) + ".scope",
		user + "a..b.service",
		"/user.slice/user-1000.slice/session-4.scope/system.slice/ssh.service",
		"/system.slice/cron.service/sshd.service",
		"/system.slice/cron.service/system.slice/ssh.service",
		"/system.slice/docker-" + strings.Repeat("9", 64) + ".scope",
	} {
		pid := 100 + i
		h.process(pid, 1, 0, "/tmp/miner", cgroup)
		if err := h.r.Kill(context.Background(), ref(pid)); err != nil {
			t.Errorf("%s: %v", cgroup, err)
		}
	}
}

func TestNetworkingAndOwnProgramsRefused(t *testing.T) {
	h := newHost(t)
	ctx := context.Background()
	refused := func(pid int, what string) {
		t.Helper()
		if _, err := h.r.Freeze(ctx, proc(pid), approved); !errors.Is(err, ErrProtected) {
			t.Errorf("freeze %s: %v", what, err)
		}
		if err := h.r.Kill(ctx, ref(pid)); !errors.Is(err, ErrProtected) {
			t.Errorf("kill %s: %v", what, err)
		}
	}
	units := []string{
		"networking.service", "system-ifup.slice/ifup@eth0.service", "NetworkManager.service",
		"systemd-networkd.service", "systemd-resolved.service", "dhclient.service",
		"system-dhcpcd.slice/dhcpcd@eth0.service", "dhcpcd.service", "wpa_supplicant.service",
		"cloud-init.service", "cloud-init-local.service", "cloud-init-network.service",
		`system-wg\x2dquick.slice/wg-quick@wg0.service`, "warden-fw.service",
	}
	for i, u := range units {
		h.process(100+i, 1, 0, "/usr/bin/python3", "/system.slice/"+u)
		refused(100+i, u)
		name := filepath.Base(u)
		if _, err := h.r.Freeze(ctx, unit(name), approved); !errors.Is(err, ErrProtected) {
			t.Errorf("unit %s: %v", name, err)
		}
	}
	for i, exe := range []string{
		"/usr/sbin/NetworkManager", "/usr/lib/systemd/systemd-networkd", "/usr/lib/systemd/systemd-resolved",
		"/usr/sbin/dhclient", "/usr/sbin/dhcpcd", "/usr/sbin/wpa_supplicant", "/usr/sbin/ifup",
		"/usr/local/bin/warden-fw", "/usr/local/bin/warden-hub", "/usr/local/bin/warden-signer (deleted)",
	} {
		h.process(200+i, 1, 0, exe, "/system.slice/other.service")
		refused(200+i, exe)
	}
	// A unit of any name that holds one of them.
	h.cgroup("/system.slice/other.service", 200)
	h.units.cgroups["other.service"] = "/system.slice/other.service"
	if _, err := h.r.Freeze(ctx, unit("other.service"), approved); !errors.Is(err, ErrProtected) {
		t.Error(err)
	}
	// The same path showing a different file is no daemon.
	h.r.genuine = func(int, string) (bool, error) { return false, nil }
	if err := h.r.Kill(ctx, ref(200)); err != nil {
		t.Error(err)
	}
	h.r.genuine = func(int, string) (bool, error) { return false, syscall.EACCES }
	if err := h.r.Kill(ctx, ref(201)); !errors.Is(err, ErrProtected) {
		t.Error(err)
	}
}

func TestGenuineNeedsTheInstalledRootFile(t *testing.T) {
	stat := func(path string) fs.FileInfo {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info
	}
	own := filepath.Join(t.TempDir(), "sshd")
	if err := os.WriteFile(own, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	ls, cat := stat("/bin/ls"), stat("/bin/cat")
	if !genuine("/bin/ls", ls, ls) {
		t.Error("the installed file refused")
	}
	if genuine("/bin/ls", cat, ls) || genuine("/x (deleted)", cat, ls) || genuine("/x", cat, nil) {
		t.Error("another root file accepted")
	}
	if os.Getuid() != 0 && genuine(own, stat(own), stat(own)) {
		t.Error("a user's own file accepted")
	}
}

// containers adds n running containers and returns their IDs.
func (h *host) containers(n int) (ids []string) {
	h.docker.paused = map[string]string{}
	for i := range n {
		id := strings.Repeat(strconv.Itoa(i), 64)
		h.docker.paused[id] = "running"
		ids = append(ids, id)
	}
	return ids
}

func TestAutomaticFreezeExpires(t *testing.T) {
	h := newHost(t)
	ctx := context.Background()
	ids := h.containers(2)
	h.process(50, 1, 0, "/tmp/m", "/system.slice/miner.service")
	h.cgroup("/system.slice/miner.service", 50)
	for _, step := range []struct {
		ref   *wardenv1.WorkloadRef
		class wardenv1.CommandClass
	}{{container(ids[0]), auto}, {container(ids[1]), approved}, {proc(50), wardenv1.CommandClass_COMMAND_CLASS_UNSPECIFIED}} {
		if _, err := h.r.Freeze(ctx, step.ref, step.class); err != nil {
			t.Fatal(err)
		}
	}
	h.docker.calls = nil
	h.now = h.now.Add(MaxAutomaticFreeze - time.Second)
	h.r = h.start()
	if err := h.r.Expire(ctx); err != nil || len(h.events) != 0 || len(h.docker.calls) != 0 {
		t.Fatal(err, h.events, h.docker.calls)
	}
	// The agent was not running when the time ran out.
	h.now = h.now.Add(48 * time.Hour)
	h.r = h.start()
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	h.r.Run(cancelled)
	if strings.Join(h.docker.calls, ",") != "unpause "+ids[0] || h.docker.paused[ids[1]] != "paused" {
		t.Fatal(h.docker.calls)
	}
	if b, _ := os.ReadFile(filepath.Join(h.root, "sys/fs/cgroup/system.slice/miner.service/cgroup.freeze")); string(b) != "0" {
		t.Fatal("process still frozen")
	}
	if len(h.events) != 2 || h.events[0].Attributes["action"] != "freeze_expired" || h.events[0].Id == "" {
		t.Fatal(h.events)
	}
	if err := h.r.Expire(ctx); err != nil || len(h.events) != 2 {
		t.Fatal(err, h.events)
	}
}

func TestApprovalEndsExpiryAndFailedReportRetries(t *testing.T) {
	h := newHost(t)
	ctx := context.Background()
	ids := h.containers(2)
	for _, id := range ids {
		if _, err := h.r.Freeze(ctx, container(id), auto); err != nil {
			t.Fatal(err)
		}
	}
	// A person confirms the first one.
	if _, err := h.r.Freeze(ctx, container(ids[0]), approved); err != nil {
		t.Fatal(err)
	}
	// A clock set back must not stretch the other.
	h.now = h.now.Add(-30 * 24 * time.Hour)
	if err := h.r.Expire(ctx); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(MaxAutomaticFreeze)
	emit := h.r.opt.Emit
	h.r.opt.Emit = func(*wardenv1.Event) error { return errors.New("spool") }
	if err := h.r.Expire(ctx); err == nil {
		t.Fatal("lost event")
	}
	h.r.opt.Emit = emit
	if h.docker.paused[ids[1]] != "running" || h.docker.paused[ids[0]] != "paused" {
		t.Fatal("wrong container resumed", h.docker.paused)
	}
	h.r = h.start()
	if err := h.r.Expire(ctx); err != nil || len(h.events) != 1 {
		t.Fatal("expiry not reported after all", err, h.events)
	}
}

func TestActiveAutomaticLimit(t *testing.T) {
	h := newHost(t)
	ctx := context.Background()
	ids := h.containers(8)
	freeze := func(i int, class wardenv1.CommandClass) error {
		h.now = h.now.Add(21 * time.Minute) // stay under the hourly limit
		_, err := h.r.Freeze(ctx, container(ids[i]), class)
		return err
	}
	for i := range MaxActiveAutomatic {
		if err := freeze(i, auto); err != nil {
			t.Fatal(i, err)
		}
	}
	h.r = h.start()
	if err := freeze(5, auto); !errors.Is(err, ErrTooManyFrozen) || h.docker.paused[ids[5]] != "running" {
		t.Fatal(err)
	}
	if err := freeze(5, approved); err != nil {
		t.Fatal("a person is not bound by the limit:", err)
	}
	if err := h.r.Unfreeze(ctx, container(ids[0])); err != nil {
		t.Fatal(err)
	}
	if err := freeze(6, auto); err != nil {
		t.Fatal("slot of an unfrozen container not freed:", err)
	}
	h.docker.paused[ids[1]] = "running" // resumed by hand
	if err := freeze(7, auto); err != nil {
		t.Fatal("slot of a resumed container not freed:", err)
	}
}
