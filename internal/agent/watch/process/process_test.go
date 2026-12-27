package process_test

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/watch"
	"warden/internal/agent/watch/process"
	"warden/internal/core"
)

func TestAnalyze(t *testing.T) {
	proc := func(comm, exe string, args ...string) watch.Process {
		return watch.Process{Comm: comm, Exe: exe, Args: args}
	}
	deleted := proc("x", "/usr/bin/x")
	deleted.Deleted = true
	nginx, shell := watch.Process{Comm: "nginx"}, watch.Process{Comm: "sh"}
	for _, tc := range []struct {
		name      string
		p         watch.Process
		ancestors []watch.Process
		replaced  bool
		want      []string
	}{
		{"ordinary", proc("ls", "/usr/bin/ls", "ls"), nil, false, nil},
		{"tmp", proc("a", "/tmp/a"), nil, false, []string{process.TempOrDeletedExe}},
		{"shm", proc("a", "/dev/shm/a"), nil, false, []string{process.TempOrDeletedExe}},
		{"deleted", deleted, nil, false, []string{process.TempOrDeletedExe}},
		{"upgraded", deleted, nil, true, nil},
		{"web shell", proc("bash", "/usr/bin/bash"), []watch.Process{nginx}, false, []string{process.ShellFromService}},
		{"nested web shell", proc("bash", "/usr/bin/bash"), []watch.Process{shell, {Comm: "php-fpm8.3"}}, false, []string{process.ShellFromService}},
		{"login shell", proc("bash", "/usr/bin/bash"), []watch.Process{{Comm: "sshd"}, nginx}, false, nil},
		{"miner args", proc("a", "/opt/a", "a", "-o", "STRATUM+TCP://pool:1"), nil, false, []string{process.MinerCommandLine}},
		{"searching", proc("grep", "/usr/bin/grep", "grep", "xmrig"), nil, false, nil},
		{"fake thread", proc("kworker/0:1", "/opt/a"), nil, false, []string{process.FakeKernelThread}},
		{"bracketed", proc("a", "/opt/a", "[kthreadd]"), nil, false, []string{process.FakeKernelThread}},
		{"real thread", proc("kworker/0:1", ""), nil, false, nil},
		{"daemon named watchdog", proc("watchdog", "/usr/sbin/watchdog", "watchdog"), nil, false, nil},
	} {
		if got := process.Analyze(tc.p, tc.ancestors, tc.replaced); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

type fixture struct {
	t    *testing.T
	root string
}

func (f fixture) write(p, c string) {
	full := filepath.Join(f.root, p)
	os.MkdirAll(filepath.Dir(full), 0o755)
	if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f fixture) process(pid int, comm, exe string, cpu int, args ...string) {
	dir := fmt.Sprintf("proc/%d/", pid)
	f.write(dir+"stat", fmt.Sprintf("%d (%s) R 1 0 0 0 0 0 0 0 0 0 %d 0 0 0 0 0 0 0 555 0 0", pid, comm, cpu))
	f.write(dir+"cmdline", strings.Join(args, "\x00")+"\x00")
	link := filepath.Join(f.root, dir+"exe")
	os.Remove(link)
	os.Symlink(exe, link)
}

func TestSample(t *testing.T) {
	fx := fixture{t, t.TempDir()}
	fx.process(100, "old", "/usr/bin/old", 0, "old")
	fsys, err := watch.OpenFS(fx.root)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()
	now := time.Unix(100000, 0)
	w := &process.Watcher{FS: fsys, Baseline: &watch.MemoryBaseline{}, Now: func() time.Time { return now },
		Logger: slog.New(slog.DiscardHandler), MiningPorts: []uint16{3333}}
	var got []string
	emit := func(ev *wardenv1.Event) {
		if ev.Kind != core.EventMinerIndicator || ev.Attributes[core.AttrStartTicks] != "555" {
			t.Errorf("event %v", ev)
		}
		got = append(got, ev.Attributes[core.AttrIndicator]+" "+ev.Attributes[core.AttrPID])
	}
	w.Sample(context.Background(), emit)
	fx.process(200, "new", "/opt/new", 0, "new")
	fx.write("proc/net/tcp", "0: 0200000A:C000 01020304:0D05 01 0:0 0:0 0 0 0 99 1\n")
	os.MkdirAll(filepath.Join(fx.root, "proc/200/fd"), 0o755)
	os.Symlink("socket:[99]", filepath.Join(fx.root, "proc/200/fd/3"))
	// Both use a whole core for twelve minutes; only the newcomer is reported.
	for i := range 13 {
		fx.process(100, "old", "/usr/bin/old", i*6000, "old")
		fx.process(200, "new", "/opt/new", i*6000, "new")
		w.Sample(context.Background(), emit)
		now = now.Add(time.Minute)
	}
	want := []string{process.MiningPool + " 200", process.SustainedCPU + " 200"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestContainers(t *testing.T) {
	c := &process.Containers{}
	var got []string
	emit := func(ev *wardenv1.Event) {
		if ev.Kind == core.EventContainerPrivileged {
			got = append(got, ev.Subject+" "+ev.Attributes[core.AttrIndicator])
		}
	}
	for _, ct := range []process.Container{
		{ID: "1", Name: "/bad", Image: "alpine", Privileged: true},
		{ID: "1", Name: "/bad", Image: "alpine", Privileged: true},
		{ID: "2", Name: "sock", Image: "alpine", Mounts: []string{"/var/run/docker.sock"}},
		{ID: "3", Name: "root", Image: "alpine", Mounts: []string{"/"}},
		{ID: "4", Name: "data", Image: "alpine", Mounts: []string{"/data"}},
		{ID: "5", Name: "coolify-sentinel", Image: "ghcr.io/coollabsio/sentinel:1", Mounts: []string{"/var/run/docker.sock"}},
		{ID: "6", Name: "coolify-proxy", Image: "traefik:v3", Mounts: []string{"/var/run/docker.sock"}},
		{ID: "7", Name: "coolify", Image: "evil", Privileged: true},
	} {
		ct.Started = true
		c.Handle(ct, emit)
	}
	want := []string{"bad privileged_container", "sock sensitive_mount", "root sensitive_mount", "coolify privileged_container"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v", got)
	}
}
