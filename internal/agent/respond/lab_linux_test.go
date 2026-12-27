//go:build lab

package respond

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/collect"
	"warden/internal/agent/dockerapi"
)

// These tests act only on a container, units and processes they create.

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.CommandContext(context.Background(), name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func startUnit(t *testing.T, unit string, args ...string) int {
	t.Helper()
	run(t, "/usr/bin/systemd-run", append([]string{"--unit=" + unit, "--collect", "--"}, args...)...)
	t.Cleanup(func() { exec.Command("/usr/bin/systemctl", "stop", unit).Run() })
	return mainPID(t, unit)
}

func mainPID(t *testing.T, unit string) int {
	t.Helper()
	pid, err := strconv.Atoi(run(t, "/usr/bin/systemctl", "show", "-p", "MainPID", "--value", unit))
	if err != nil || pid == 0 {
		t.Fatal("no main pid", err)
	}
	return pid
}

func processRef(t *testing.T, pid int) *wardenv1.ProcessRef {
	t.Helper()
	st, err := collect.ReadStat("/", pid)
	if err != nil {
		t.Fatal(err)
	}
	return &wardenv1.ProcessRef{Pid: uint32(pid), StartTimeTicks: st.StartTicks}
}

func state(t *testing.T, pid int, want string) {
	t.Helper()
	// A signal takes effect shortly after it is sent.
	var st collect.ProcStat
	for range 200 {
		st, _ = collect.ReadStat("/", pid)
		if strings.IndexByte(want, st.State) >= 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("pid %d is %q, want %q", pid, st.State, want)
}

func labResponder() (*Responder, *history) {
	h := &history{}
	return New(Options{Containers: dockerapi.New(dockerapi.DefaultSocket), Units: Systemd{}, History: h,
		RestartAllowlist: []string{"wl-respond-lone.service"}}), h
}

func freeze(t *testing.T, r *Responder, w *wardenv1.WorkloadRef, want Method) {
	t.Helper()
	if m, err := r.Freeze(context.Background(), w, auto); err != nil || m != want {
		t.Fatal(m, err)
	}
}

func TestLabProcessAndUnit(t *testing.T) {
	ctx := context.Background()
	r, h := labResponder()
	lone := startUnit(t, "wl-respond-lone.service", "/usr/bin/sleep", "300")
	pair := startUnit(t, "wl-respond-pair.service", "/usr/bin/bash", "-c", "/usr/bin/sleep 300 & wait")

	loneRef := &wardenv1.WorkloadRef{Target: &wardenv1.WorkloadRef_Process{Process: processRef(t, lone)}}
	freeze(t, r, loneRef, MethodCgroupFreeze)
	if !r.frozen(collect.CgroupOf("/", lone)) {
		t.Fatal("not frozen")
	}
	if err := r.Unfreeze(ctx, loneRef); err != nil || r.frozen(collect.CgroupOf("/", lone)) {
		t.Fatal(err)
	}

	pairRef := &wardenv1.WorkloadRef{Target: &wardenv1.WorkloadRef_Process{Process: processRef(t, pair)}}
	freeze(t, r, pairRef, MethodSigstop)
	state(t, pair, "T")
	if err := r.Unfreeze(ctx, pairRef); err != nil {
		t.Fatal(err)
	}
	state(t, pair, "SR")

	h.data = nil
	{
		u := &wardenv1.WorkloadRef{Target: &wardenv1.WorkloadRef_SystemdUnit{SystemdUnit: "wl-respond-pair.service"}}
		freeze(t, r, u, MethodCgroupFreeze)
		if !r.frozen("/system.slice/wl-respond-pair.service") {
			t.Fatal("unit not frozen")
		}
		if err := r.Unfreeze(ctx, u); err != nil || r.frozen("/system.slice/wl-respond-pair.service") {
			t.Fatal(err)
		}
		if err := r.RestartUnit(ctx, "wl-respond-lone.service"); err != nil {
			t.Fatal(err)
		}
		if mainPID(t, "wl-respond-lone.service") == lone {
			t.Fatal("not restarted")
		}
	}

	ref := processRef(t, pair)
	wrong := &wardenv1.ProcessRef{Pid: ref.Pid, StartTimeTicks: ref.StartTimeTicks + 1}
	if err := r.Kill(ctx, wrong); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
	if err := r.Kill(ctx, ref); err != nil {
		t.Fatal(err)
	}
	state(t, pair, "Z\x00")
}

func TestLabContainer(t *testing.T) {
	ctx := context.Background()
	r, _ := labResponder()
	const name = "wl-respond-ct"
	if exec.Command("/usr/bin/docker", "image", "inspect", "wl-busybox").Run() != nil {
		t.Skip("needs the wl-busybox image")
	}
	id := run(t, "/usr/bin/docker", "run", "-d", "--rm", "--name", name, "--network", "none", "wl-busybox", "/bin/busybox", "sleep", "300")
	t.Cleanup(func() { exec.Command("/usr/bin/docker", "rm", "-f", name).Run() })
	ref := &wardenv1.WorkloadRef{Target: &wardenv1.WorkloadRef_ContainerId{ContainerId: id}}
	freeze(t, r, ref, MethodDockerPause)
	freeze(t, r, ref, MethodDockerPause)
	if got := run(t, "/usr/bin/docker", "inspect", "-f", "{{.State.Status}}", name); got != "paused" {
		t.Fatal(got)
	}
	if err := r.Unfreeze(ctx, ref); err != nil {
		t.Fatal(err)
	}
	if got := run(t, "/usr/bin/docker", "inspect", "-f", "{{.State.Status}}", name); got != "running" {
		t.Fatal(got)
	}
	c, err := dockerapi.New(dockerapi.DefaultSocket).Inspect(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	// A process inside a container is stopped on its own.
	freeze(t, r, &wardenv1.WorkloadRef{Target: &wardenv1.WorkloadRef_Process{Process: processRef(t, c.PID)}}, MethodSigstop)
	state(t, c.PID, "T")
	if err := r.Kill(ctx, processRef(t, c.PID)); err != nil {
		t.Fatal(err)
	}
}

// TestLabRefusals asks to kill the real daemons and expects to be refused. A
// signal cannot be sent by mistake: the pin used here refuses to deliver.
func TestLabRefusals(t *testing.T) {
	r, _ := labResponder()
	r.opt.Pin = func(int) (Handle, error) { return inert{t}, nil }
	seen := map[string]bool{}
	for _, pid := range allPIDs() {
		st, err := collect.ReadStat("/", pid)
		if err != nil {
			continue
		}
		exe, _ := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
		kernel := st.Flags&collect.PFKthread != 0
		if !kernel && !protectedPath(exe) {
			continue
		}
		if err := r.protectProcess(context.Background(), st); !errors.Is(err, ErrProtected) {
			t.Errorf("%d %s %s: %v", pid, st.Comm, exe, err)
		}
		if !kernel {
			seen[exe] = true
		}
	}
	t.Log("refused:", seen)
	for _, u := range []string{"ssh.service", "docker.service", "systemd-journald.service"} {
		if _, err := r.Freeze(context.Background(), &wardenv1.WorkloadRef{Target: &wardenv1.WorkloadRef_SystemdUnit{SystemdUnit: u}}, auto); !errors.Is(err, ErrProtected) {
			t.Error(u, err)
		}
	}
}

type inert struct{ t *testing.T }

func (i inert) Signal(syscall.Signal) error { i.t.Error("signal sent"); return nil }
func (inert) Close() error                  { return nil }

func allPIDs() []int {
	var out []int
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err == nil {
			out = append(out, pid)
		}
	}
	return out
}

func TestLabSnapshot(t *testing.T) {
	r, _ := labResponder()
	start := time.Now()
	data, err := r.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var s Snapshot
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d bytes in %v: processes %d connections %d sessions %d cron %d units %d keys %d modules %d containers %d truncated %v errors %v",
		len(data), time.Since(start), len(s.Processes), len(s.Connections), len(s.Sessions), len(s.Cron), len(s.Units), len(s.Keys), len(s.Modules), len(s.Containers), s.Truncated, s.Errors)
}

// A program bind-mounted over a daemon's path, in a mount namespace of its own,
// and a unit named after one give no protection.
func TestLabNoImmunity(t *testing.T) {
	r, _ := labResponder()
	const unit = "wl-respond-fake.service"
	startUnit(t, unit, "/usr/bin/unshare", "--mount", "--propagation", "private", "/usr/bin/sh", "-c",
		"mount --bind /usr/bin/sleep /usr/sbin/sshd && exec /usr/sbin/sshd 300")
	var pid int
	for range 400 {
		pid = mainPID(t, unit)
		if exe, _ := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe"); exe == "/usr/sbin/sshd" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if exe, _ := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe"); exe != "/usr/sbin/sshd" {
		t.Fatal("not set up:", exe)
	}
	if err := r.Kill(context.Background(), processRef(t, pid)); err != nil {
		t.Fatal(err)
	}
	run(t, "/usr/bin/systemd-run", "--unit=dhclient-wlfake", "--slice=user.slice", "--collect", "--", "/usr/bin/sleep", "300")
	t.Cleanup(func() { exec.Command("/usr/bin/systemctl", "stop", "dhclient-wlfake.service").Run() })
	if err := r.Kill(context.Background(), processRef(t, mainPID(t, "dhclient-wlfake.service"))); err != nil {
		t.Fatal(err)
	}
}
