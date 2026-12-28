// Package respond acts on a workload that looks hostile (freeze, unfreeze,
// kill), restarts allowed units and takes the evidence snapshot.
//
// Refusals come before actions: nothing here will stop PID 1, sshd, systemd's
// own units, what keeps the network up, Warden's programs, Docker, containerd,
// kernel threads or a deploy platform itself, and a process is only touched through a
// pidfd whose start time matches. A freeze that no person approved ends by
// itself after MaxAutomaticFreeze.
package respond

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/collect"
	"warden/internal/agent/dockerapi"
)

var (
	// ErrProtected means the workload is one the agent never touches.
	ErrProtected = errors.New("protected workload")
	// ErrRateLimited means too many freezes happened in the last hour.
	ErrRateLimited = errors.New("freeze rate limit reached")
	// ErrStale means the process is gone or its PID now belongs to another.
	ErrStale = errors.New("process no longer exists")
	// ErrNotAllowed means the unit is not on the restart allowlist.
	ErrNotAllowed = errors.New("unit not on the restart allowlist")
	// ErrInvalid means the request does not name a workload.
	ErrInvalid = errors.New("invalid workload")
)

const (
	// FreezesPerHour is the most freezes the agent performs in an hour.
	FreezesPerHour = 3

	maxCgroupProcs = 4096
	maxCgroupDirs  = 256
)

// Method says how a workload was frozen.
type Method string

// The ways a workload is frozen.
const (
	MethodDockerPause  Method = "docker_pause"
	MethodCgroupFreeze Method = "cgroup_freeze"
	MethodSigstop      Method = "sigstop"
)

// Containers is what is needed from Docker.
type Containers interface {
	Containers(ctx context.Context) ([]dockerapi.Container, error)
	Inspect(ctx context.Context, id string) (dockerapi.Container, error)
	Pause(ctx context.Context, id string) error
	Unpause(ctx context.Context, id string) error
}

// Units is what is needed from systemd. NewSystemd implements it over D-Bus.
type Units interface {
	// ControlGroup returns the cgroup path of a running service or scope.
	ControlGroup(ctx context.Context, unit string) (string, error)
	Restart(ctx context.Context, unit string) error
}

// History keeps the freeze state on disk, across restarts and reboots. Before
// the first Save, Load returns the zero state.
type History interface {
	Load() (FreezeState, error)
	Save(FreezeState) error
}

// Handle is a hold on one process that cannot move to another.
type Handle interface {
	Signal(sig syscall.Signal) error
	Close() error
}

// Options configure a Responder. Containers may be nil when there is no
// Docker; Units and History are required for the actions that use them.
type Options struct {
	Root             string // "/" when empty
	Containers       Containers
	Units            Units
	History          History
	RestartAllowlist []string
	Pin              func(pid int) (Handle, error) // pidfd when nil
	SelfPID          int
	Now              func() time.Time
	// Emit queues an event; a freeze stays on record until it succeeds.
	Emit func(*wardenv1.Event) error
	Log  *slog.Logger
}

// Responder performs actions one at a time.
type Responder struct {
	opt Options
	mu  sync.Mutex
	// genuine is replaced by tests, whose processes have no real files.
	genuine func(pid int, link string) (bool, error)
}

// New returns a Responder.
func New(opt Options) *Responder {
	if opt.Root == "" {
		opt.Root = "/"
	}
	if opt.Pin == nil {
		opt.Pin = pin
	}
	if opt.SelfPID == 0 {
		opt.SelfPID = os.Getpid()
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Log == nil {
		opt.Log = slog.New(slog.DiscardHandler)
	}
	opt.RestartAllowlist = slices.Clone(opt.RestartAllowlist)
	r := &Responder{opt: opt}
	r.genuine = r.genuineExecutable
	return r
}

// Freeze suspends a workload without destroying it, and says how. The class is
// that of the key which signed the command: unless it is approved, the freeze
// expires and counts towards MaxActiveAutomatic. Freezing what is already
// frozen succeeds and costs nothing.
func (r *Responder) Freeze(ctx context.Context, ref *wardenv1.WorkloadRef, class wardenv1.CommandClass) (Method, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch t := ref.GetTarget().(type) {
	case *wardenv1.WorkloadRef_ContainerId:
		return r.freezeContainer(ctx, t.ContainerId, class)
	case *wardenv1.WorkloadRef_SystemdUnit:
		return r.freezeUnit(ctx, t.SystemdUnit, class)
	case *wardenv1.WorkloadRef_Process:
		return r.freezeProcess(ctx, t.Process, class)
	}
	return "", ErrInvalid
}

// Unfreeze resumes a workload. It does not count against the limit.
func (r *Responder) Unfreeze(ctx context.Context, ref *wardenv1.WorkloadRef) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch t := ref.GetTarget().(type) {
	case *wardenv1.WorkloadRef_ContainerId:
		if r.opt.Containers == nil {
			return dockerapi.ErrUnavailable
		}
		c, err := r.opt.Containers.Inspect(ctx, t.ContainerId)
		if err != nil {
			return err
		}
		if c.State == "paused" {
			if err := r.opt.Containers.Unpause(ctx, c.ID); err != nil {
				return err
			}
		}
		return r.forget(FrozenByAgent{ContainerID: c.ID}.key())
	case *wardenv1.WorkloadRef_SystemdUnit:
		cgroup, err := r.unitCgroup(ctx, t.SystemdUnit)
		if err != nil {
			return err
		}
		if err := r.writeFreeze(cgroup, "0"); err != nil {
			return err
		}
		return r.forget(FrozenByAgent{Cgroup: cgroup}.key())
	case *wardenv1.WorkloadRef_Process:
		h, _, err := r.identify(t.Process)
		if err != nil {
			return err
		}
		defer h.Close()
		cgroup := collect.CgroupOf(r.opt.Root, int(t.Process.GetPid()))
		done := []string{FrozenByAgent{PID: t.Process.GetPid(), StartTicks: t.Process.GetStartTimeTicks()}.key()}
		if r.alone(cgroup, int(t.Process.GetPid())) && r.frozen(cgroup) {
			if err := r.writeFreeze(cgroup, "0"); err != nil {
				return err
			}
			done = append(done, FrozenByAgent{Cgroup: cgroup}.key())
		}
		if err := h.Signal(syscall.SIGCONT); err != nil {
			return err
		}
		return r.forget(done...)
	}
	return ErrInvalid
}

// Kill ends one process.
func (r *Responder) Kill(ctx context.Context, p *wardenv1.ProcessRef) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	h, st, err := r.identify(p)
	if err != nil {
		return err
	}
	defer h.Close()
	if err := r.protectProcess(ctx, st); err != nil {
		return err
	}
	if err := h.Signal(syscall.SIGKILL); err != nil {
		return fmt.Errorf("kill process: %w", err)
	}
	return nil
}

// RestartUnit restarts a unit that is on the allowlist, named exactly.
func (r *Responder) RestartUnit(ctx context.Context, unit string) error {
	if !unitName.MatchString(unit) || !slices.Contains(r.opt.RestartAllowlist, unit) {
		return ErrNotAllowed
	}
	if r.opt.Units == nil {
		return errors.New("systemd unavailable")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.opt.Units.Restart(ctx, unit); err != nil {
		return fmt.Errorf("restart unit: %w", err)
	}
	return nil
}

func (r *Responder) freezeContainer(ctx context.Context, id string, class wardenv1.CommandClass) (Method, error) {
	if r.opt.Containers == nil {
		return "", dockerapi.ErrUnavailable
	}
	c, err := r.opt.Containers.Inspect(ctx, id)
	if err != nil {
		return "", err
	}
	if platformContainer(c) {
		return "", fmt.Errorf("%w: part of the deploy platform", ErrProtected)
	}
	record := FrozenByAgent{Method: MethodDockerPause, ContainerID: c.ID}
	switch c.State {
	case "paused":
		return r.already(class, record)
	case "running":
	default:
		return "", fmt.Errorf("%w: container is %q", ErrInvalid, c.State)
	}
	if err := r.reserve(ctx, class, record); err != nil {
		return "", err
	}
	if err := r.opt.Containers.Pause(ctx, c.ID); err != nil {
		return "", errors.Join(err, r.forget(record.key()))
	}
	return MethodDockerPause, nil
}

// Containers of the deploy platforms the agent recognises, so that the tool
// which manages the server is never frozen or killed. Coolify is the one known
// today; add others here.
var platformNames = map[string]bool{
	"coolify": true, "coolify-db": true, "coolify-redis": true,
	"coolify-realtime": true, "coolify-proxy": true, "coolify-sentinel": true,
}

// platformContainer reports a platform's own containers, not the applications
// it deploys.
func platformContainer(c dockerapi.Container) bool {
	return platformNames[c.Name] || strings.Contains(c.Image, "coollabsio/")
}

var unitName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9:_.@\\-]{0,200}\.(service|scope)$`)

// protectedService reports services of the host that keep the server
// reachable, running and observed. It goes by name, so it is only to be asked
// about units of the system manager: anyone can name a unit of their own.
func protectedService(unit string) bool {
	name, ok := strings.CutSuffix(unit, ".service")
	if !ok {
		return unit == "init.scope"
	}
	name, _, _ = strings.Cut(name, "@")
	switch name {
	case "ssh", "sshd", "docker", "containerd", "dbus", "dbus-broker",
		"networking", "network", "wg-quick", "cloud-config":
		return true
	}
	return slices.ContainsFunc(protectedPrefixes, func(p string) bool { return strings.HasPrefix(name, p) })
}

var protectedPrefixes = []string{
	"systemd-", "warden", "NetworkManager", "ifup", "dhclient", "dhcpcd", "wpa_supplicant", "cloud-init",
}

// systemUnit returns the unit a cgroup belongs to when the system manager put
// it in system.slice (directly, or in the slice of its template), and "" for
// anything else. Cgroups below a unit are that unit's to name, and everything
// under user.slice belongs to users.
func systemUnit(cgroup string) string {
	if cgroup == "/init.scope" {
		return "init.scope"
	}
	rest, ok := strings.CutPrefix(cgroup, "/system.slice/")
	for ok {
		part, below, _ := strings.Cut(rest, "/")
		if !strings.HasPrefix(part, "system-") || !strings.HasSuffix(part, ".slice") {
			return part
		}
		rest = below
		ok = below != ""
	}
	return ""
}

// containerOf is the container a cgroup belongs to. Users can name their own
// scopes like Docker's, so none under user.slice counts.
func containerOf(cgroup string) string {
	if strings.HasPrefix(cgroup, "/user.slice/") {
		return ""
	}
	return collect.ContainerIDFromCgroup(cgroup)
}

// protectedUnit is the stricter rule for freezing a whole unit: units that
// hold people's sessions, and containers, are out as well.
func protectedUnit(unit string) bool {
	return protectedService(unit) ||
		strings.HasPrefix(unit, "user@") || strings.HasPrefix(unit, "session-") ||
		strings.HasPrefix(unit, "docker-")
}

// ProtectedUnit reports a unit of the system manager that nothing acts on: what
// keeps the server reachable, running and observed, sessions and containers.
func ProtectedUnit(unit string) bool { return protectedUnit(unit) }

func (r *Responder) unitCgroup(ctx context.Context, unit string) (string, error) {
	if !unitName.MatchString(unit) {
		return "", ErrInvalid
	}
	if protectedUnit(unit) {
		return "", fmt.Errorf("%w: unit %s", ErrProtected, unit)
	}
	if r.opt.Units == nil {
		return "", errors.New("systemd unavailable")
	}
	cgroup, err := r.opt.Units.ControlGroup(ctx, unit)
	if err != nil {
		return "", fmt.Errorf("find unit cgroup: %w", err)
	}
	// An alias resolves to another name, which is checked too.
	if path.Clean(cgroup) != cgroup || !strings.HasPrefix(cgroup, "/") || !unitName.MatchString(path.Base(cgroup)) {
		return "", fmt.Errorf("%w: unit has no cgroup of its own", ErrInvalid)
	}
	if protectedUnit(path.Base(cgroup)) {
		return "", fmt.Errorf("%w: unit %s", ErrProtected, path.Base(cgroup))
	}
	return cgroup, nil
}

func (r *Responder) freezeUnit(ctx context.Context, unit string, class wardenv1.CommandClass) (Method, error) {
	cgroup, err := r.unitCgroup(ctx, unit)
	if err != nil {
		return "", err
	}
	members, _, err := r.members(cgroup)
	if err != nil {
		return "", fmt.Errorf("list unit processes: %w", err)
	}
	for _, pid := range members {
		st, err := collect.ReadStat(r.opt.Root, pid)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("inspect unit process: %w", err)
		}
		if err := r.protectProcess(ctx, st); err != nil && !errors.Is(err, ErrStale) {
			return "", err
		}
	}
	record := FrozenByAgent{Method: MethodCgroupFreeze, Cgroup: cgroup}
	if r.frozen(cgroup) {
		return r.already(class, record)
	}
	if err := r.reserve(ctx, class, record); err != nil {
		return "", err
	}
	if err := r.writeFreeze(cgroup, "1"); err != nil {
		return "", errors.Join(err, r.forget(record.key()))
	}
	return MethodCgroupFreeze, nil
}

func (r *Responder) freezeProcess(ctx context.Context, p *wardenv1.ProcessRef, class wardenv1.CommandClass) (Method, error) {
	h, st, err := r.identify(p)
	if err != nil {
		return "", err
	}
	defer h.Close()
	if err := r.protectProcess(ctx, st); err != nil {
		return "", err
	}
	cgroup := collect.CgroupOf(r.opt.Root, st.PID)
	alone := r.alone(cgroup, st.PID)
	stopped := FrozenByAgent{Method: MethodSigstop, PID: p.GetPid(), StartTicks: p.GetStartTimeTicks()}
	whole := FrozenByAgent{Method: MethodCgroupFreeze, Cgroup: cgroup}
	record := stopped
	if alone {
		record = whole
	}
	switch {
	case alone && r.frozen(cgroup):
		return r.already(class, whole)
	case st.State == 'T':
		return r.already(class, stopped)
	}
	if err := r.reserve(ctx, class, record); err != nil {
		return "", err
	}
	if alone {
		if r.writeFreeze(cgroup, "1") == nil {
			return MethodCgroupFreeze, nil
		}
		// Stop the process instead, and record that.
		if err := r.forget(whole.key()); err != nil {
			return "", err
		}
		s, err := r.load()
		if err != nil {
			return "", err
		}
		if class != wardenv1.CommandClass_COMMAND_CLASS_APPROVED {
			stopped.BootID, stopped.ExpiresAt = r.bootID(), r.opt.Now().Add(MaxAutomaticFreeze)
			s.Active = append(s.Active, stopped)
			if err := r.save(s); err != nil {
				return "", err
			}
		}
	}
	if err := h.Signal(syscall.SIGSTOP); err != nil {
		return "", errors.Join(fmt.Errorf("stop process: %w", err), r.forget(stopped.key()))
	}
	return MethodSigstop, nil
}

// identify pins the process first and compares start times second, so the
// handle is known to be the process the caller meant.
func (r *Responder) identify(p *wardenv1.ProcessRef) (Handle, collect.ProcStat, error) {
	var none collect.ProcStat
	pid := int(p.GetPid())
	if pid <= 0 || p.GetStartTimeTicks() == 0 {
		return nil, none, ErrInvalid
	}
	if pid == 1 || pid == r.opt.SelfPID {
		return nil, none, ErrProtected
	}
	h, err := r.opt.Pin(pid)
	if errors.Is(err, syscall.ESRCH) {
		return nil, none, ErrStale
	}
	if err != nil {
		return nil, none, fmt.Errorf("open process: %w", err)
	}
	st, err := collect.ReadStat(r.opt.Root, pid)
	if err != nil || st.StartTicks != p.GetStartTimeTicks() {
		h.Close()
		return nil, none, ErrStale
	}
	return h, st, nil
}

// Executables of the daemons that must keep running. The path is compared, not
// the process name, which any program can choose for itself.
var protectedExecutables = map[string]bool{
	"/usr/sbin/sshd": true, "/usr/bin/sshd": true,
	"/usr/lib/openssh/sshd-session": true, "/usr/lib/openssh/sshd-auth": true,
	"/usr/libexec/openssh/sshd-session": true, "/usr/libexec/openssh/sshd-auth": true,
	"/usr/bin/dockerd": true, "/usr/sbin/dockerd": true, "/usr/bin/docker-proxy": true,
	"/usr/bin/containerd": true, "/usr/bin/containerd-shim-runc-v2": true,
	"/usr/bin/dbus-daemon": true, "/usr/bin/dbus-broker": true,
	"/usr/sbin/NetworkManager": true, "/usr/sbin/ifup": true, "/sbin/ifup": true,
	"/usr/sbin/dhclient": true, "/sbin/dhclient": true,
	"/usr/sbin/dhcpcd": true, "/sbin/dhcpcd": true,
	"/usr/sbin/wpa_supplicant": true, "/sbin/wpa_supplicant": true,
}

var protectedExecutablePrefixes = []string{
	"/usr/lib/systemd/systemd", "/lib/systemd/systemd",
	"/usr/local/bin/warden-", "/usr/local/sbin/warden-", "/usr/bin/warden-",
}

func protectedPath(exe string) bool {
	return protectedExecutables[exe] ||
		slices.ContainsFunc(protectedExecutablePrefixes, func(p string) bool { return strings.HasPrefix(exe, p) })
}

func (r *Responder) protectProcess(ctx context.Context, st collect.ProcStat) error {
	refuse := func(why string) error { return fmt.Errorf("%w: %s", ErrProtected, why) }
	switch {
	case st.PID <= 2 || st.PID == r.opt.SelfPID:
		return refuse("init or the agent")
	case st.PPID == 2 || st.Flags&collect.PFKthread != 0:
		return refuse("kernel thread")
	}
	cgroup := collect.CgroupOf(r.opt.Root, st.PID)
	if cgroup == "" {
		return refuse("its cgroup cannot be read")
	}
	if id := containerOf(cgroup); id != "" {
		if r.opt.Containers == nil {
			return refuse("in a container that cannot be checked")
		}
		c, err := r.opt.Containers.Inspect(ctx, id)
		switch {
		case err == nil && platformContainer(c):
			return refuse("part of the deploy platform")
		case err == nil:
			// Paths inside a container are its own, so only the
			// container decides.
			return nil
		case !errors.Is(err, dockerapi.ErrNotFound):
			return fmt.Errorf("%w: its container cannot be checked: %w", ErrProtected, err)
		}
		// Not a container, whatever its cgroup is called.
	}
	if unit := systemUnit(cgroup); protectedService(unit) {
		return refuse("belongs to " + unit)
	}
	if own := collect.CgroupOf(r.opt.Root, r.opt.SelfPID); own == cgroup && strings.HasSuffix(own, ".service") {
		return refuse("part of the agent")
	}
	exe, err := os.Readlink(r.proc(st.PID, "exe"))
	genuine := false
	if err == nil && protectedPath(strings.TrimSuffix(exe, deletedSuffix)) {
		genuine, err = r.genuine(st.PID, exe)
	}
	switch {
	case errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH):
		return ErrStale // it has exited or is a zombie
	case err != nil:
		return refuse("its executable cannot be checked")
	case genuine:
		return refuse(exe)
	}
	return nil
}

func (r *Responder) proc(pid int, name string) string {
	return r.path("proc/" + strconv.Itoa(pid) + "/" + name)
}

func (r *Responder) path(p string) string {
	return strings.TrimSuffix(r.opt.Root, "/") + "/" + p
}

func (r *Responder) cgroupPath(cgroup, file string) string {
	return r.path("sys/fs/cgroup" + cgroup + "/" + file)
}

// members lists the processes of a cgroup and its descendants, and says how
// many descendants there are.
func (r *Responder) members(cgroup string) (pids []int, children int, err error) {
	queue := []string{cgroup}
	for i := 0; i < len(queue); i++ {
		if len(queue) > maxCgroupDirs || len(pids) > maxCgroupProcs {
			return nil, 0, errors.New("cgroup too large")
		}
		data, err := collect.ReadBounded(r.cgroupPath(queue[i], "cgroup.procs"), 1<<20)
		if err != nil {
			return nil, 0, err
		}
		for _, f := range strings.Fields(string(data)) {
			if pid, err := strconv.Atoi(f); err == nil {
				pids = append(pids, pid)
			}
		}
		entries, err := os.ReadDir(r.cgroupPath(queue[i], ""))
		if err != nil {
			return nil, 0, err
		}
		for _, e := range entries {
			if e.IsDir() {
				queue = append(queue, queue[i]+"/"+e.Name())
			}
		}
	}
	return pids, len(queue) - 1, nil
}

// alone reports whether freezing the cgroup would stop this process and
// nothing else. Container cgroups are Docker's to manage.
func (r *Responder) alone(cgroup string, pid int) bool {
	base := path.Base(cgroup)
	if !unitName.MatchString(base) || strings.HasPrefix(base, "user@") || strings.HasPrefix(base, "session-") ||
		protectedService(systemUnit(cgroup)) || containerOf(cgroup) != "" {
		return false
	}
	pids, children, err := r.members(cgroup)
	return err == nil && children == 0 && len(pids) == 1 && pids[0] == pid
}

func (r *Responder) frozen(cgroup string) bool {
	data, err := collect.ReadBounded(r.cgroupPath(cgroup, "cgroup.freeze"), 8)
	return err == nil && strings.TrimSpace(string(data)) == "1"
}

func (r *Responder) writeFreeze(cgroup, value string) error {
	f, err := os.OpenFile(r.cgroupPath(cgroup, "cgroup.freeze"), os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return fmt.Errorf("open cgroup.freeze: %w", err)
	}
	_, err = f.WriteString(value)
	if err := errors.Join(err, f.Close()); err != nil {
		return fmt.Errorf("write cgroup.freeze: %w", err)
	}
	return nil
}
