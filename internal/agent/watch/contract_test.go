package watch_test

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
	"warden/internal/agent/watch/accounts"
	"warden/internal/agent/watch/login"
	"warden/internal/agent/watch/process"
)

// render writes an event's kind and the named attributes, all as the literal
// strings the hub matches on.
func render(ev *wardenv1.Event, keys ...string) string {
	out := ev.Kind
	for _, k := range keys {
		if v := ev.Attributes[k]; v != "" {
			out += " " + k + "=" + v
		}
	}
	return out
}

func TestContractLogin(t *testing.T) {
	const fp = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	const from = " from 192.0.2.1 port 5 ssh2"
	for _, tc := range []struct{ msg, want string }{
		{"Accepted password for root" + from, "login.succeeded user=root source_ip=192.0.2.1 method=password"},
		{"Accepted keyboard-interactive/pam for root" + from, "login.succeeded user=root source_ip=192.0.2.1 method=keyboard-interactive"},
		{"Accepted publickey for a" + from + ": ED25519-CERT " + fp + " ID term-1 (serial 1) CA ED25519 " + fp,
			"login.succeeded user=a source_ip=192.0.2.1 method=publickey fingerprint=" + fp + " cert_key_id=term-1"},
		{"Accepted publickey for a" + from + ": ED25519-CERT " + fp + " ID  (serial 1) CA ED25519 " + fp,
			"login.succeeded user=a source_ip=192.0.2.1 method=publickey fingerprint=" + fp + " cert_key_id=(empty)"},
		{"Failed publickey for root" + from + ": ED25519 " + fp, "login.failed user=root source_ip=192.0.2.1 method=publickey fingerprint=" + fp},
		// A name imitating sshd's suffix must not hide a trap key.
		{"Failed publickey for invalid user x from 1.1.1.1 port 1" + from + ": ED25519 " + fp,
			"login.failed user=x from 1.1.1.1 port 1 source_ip=192.0.2.1 method=publickey fingerprint=" + fp},
		{"Invalid user backupadm from 192.0.2.1 port 5", "login.failed user=backupadm source_ip=192.0.2.1"},
	} {
		got := "nothing"
		if ev := login.Parse("sshd", tc.msg); ev != nil {
			got = render(ev, "user", "source_ip", "method", "fingerprint", "cert_key_id")
		}
		if got != tc.want {
			t.Errorf("%q\n got %s\nwant %s", tc.msg, got, tc.want)
		}
	}
}

func TestContractProcesses(t *testing.T) {
	root := t.TempDir()
	proc := func(pid, ppid int, comm, exe string, args ...string) {
		dir := filepath.Join(root, fmt.Sprintf("proc/%d", pid))
		os.MkdirAll(dir, 0o755)
		os.WriteFile(dir+"/stat", fmt.Appendf(nil, "%d (%s) S %d 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 77 0 0", pid, comm, ppid), 0o644)
		os.WriteFile(dir+"/cmdline", []byte(strings.Join(args, "\x00")), 0o644)
		os.Symlink(exe, dir+"/exe")
	}
	proc(10, 1, "nginx", "/usr/sbin/nginx", "nginx")
	proc(11, 10, "sh", "/usr/bin/dash", "sh")
	proc(12, 11, "sh", "/usr/bin/dash", "sh")
	proc(13, 1, "cron", "/usr/sbin/cron", "cron")
	proc(20, 13, "kworker/1:2", "/tmp/k (deleted)", "k", "--donate-level=1")
	fsys, err := watch.OpenFS(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()
	w := &process.Watcher{FS: fsys, Baseline: &watch.MemoryBaseline{}, Now: time.Now, Logger: slog.New(slog.DiscardHandler)}
	var got []string
	for _, pid := range []int{12, 20, 20} {
		w.Examine(pid, func(ev *wardenv1.Event) {
			got = append(got, render(ev, "indicator", "pid", "start_ticks", "exe", "parent"))
		})
	}
	want := []string{
		"process.unexpected_shell indicator=shell_from_service pid=12 start_ticks=77 exe=/usr/bin/dash parent=nginx",
		"process.suspicious indicator=temp_or_deleted_exe pid=20 start_ticks=77 exe=/tmp/k (deleted) parent=cron",
		"process.miner_indicator indicator=miner_args,fake_kernel_thread,web_or_cron_child pid=20 start_ticks=77 exe=/tmp/k (deleted) parent=cron",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
	for name, value := range map[string]string{
		"pool_connection": process.MiningPool, "high_cpu_new": process.SustainedCPU,
		"miner_args": process.MinerCommandLine, "temp_or_deleted_exe": process.TempOrDeletedExe,
		"fake_kernel_thread": process.FakeKernelThread, "web_or_cron_child": process.SpawnedByWebOrCron,
	} {
		if name != value {
			t.Errorf("indicator %q is %q", name, value)
		}
	}
}

func TestContractAccounts(t *testing.T) {
	root := t.TempDir()
	os.Mkdir(filepath.Join(root, "etc"), 0o755)
	set := func(group string) {
		os.WriteFile(filepath.Join(root, "etc/passwd"), []byte("a:x:1:1::/home/a:/bin/sh\n"), 0o644)
		os.WriteFile(filepath.Join(root, "etc/group"), []byte(group), 0o644)
	}
	set("docker:x:9:\n")
	fsys, err := watch.OpenFS(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()
	d := accounts.New(fsys, &watch.MemoryBaseline{}, time.Now, slog.New(slog.DiscardHandler))
	var got []string
	for _, group := range []string{"docker:x:9:\n", "docker:x:9:a\n"} {
		set(group)
		if err := d.Check(context.Background(), func(ev *wardenv1.Event) { got = append(got, render(ev, "user", "group")) }); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(got, []string{"account.group_member_added user=a group=docker"}) {
		t.Errorf("got %q", got)
	}
}
