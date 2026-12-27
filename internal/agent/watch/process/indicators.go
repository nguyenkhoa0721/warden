// Package process watches what runs on a server for the signs of an intrusion
// listed in SPEC.md sections 7.3 and 7.4. It reports each sign; scoring them is
// the hub's job.
package process

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"warden/internal/agent/watch"
)

// Indicator names, reported in core.AttrIndicator. Those on miner events are
// the values the hub scores (SPEC.md section 7.4) and are comma-separated when
// one event carries several.
const (
	TempOrDeletedExe    = "temp_or_deleted_exe"
	MinerCommandLine    = "miner_args"
	FakeKernelThread    = "fake_kernel_thread"
	MiningPool          = "pool_connection"
	SustainedCPU        = "high_cpu_new"
	SpawnedByWebOrCron  = "web_or_cron_child"
	ShellFromService    = "shell_from_service"
	KernelModule        = "kernel_module"
	PrivilegedContainer = "privileged_container"
	SensitiveMount      = "sensitive_mount"
)

var shells = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ash": true, "ksh": true, "csh": true, "tcsh": true, "fish": true}

var webServers = map[string]bool{"nginx": true, "apache2": true, "httpd": true, "caddy": true, "traefik": true, "lighttpd": true}

var databases = map[string]bool{
	"mysqld": true, "mariadbd": true, "postgres": true, "postmaster": true, "mongod": true, "redis-server": true,
}

func isWeb(comm string) bool { return webServers[comm] || strings.HasPrefix(comm, "php-fpm") }

func isService(comm string) bool { return isWeb(comm) || databases[comm] }

// webOrCron reports whether a web server or cron is among the ancestors.
func webOrCron(ancestors []watch.Process) bool {
	return slices.ContainsFunc(ancestors, func(a watch.Process) bool {
		return isWeb(a.Comm) || a.Comm == "cron" || a.Comm == "crond"
	})
}

var minerMarkers = []string{"stratum+tcp", "stratum+ssl", "stratum+udp", "stratum://", "--donate-level", "randomx",
	"cryptonight", "--coin=monero", "--coin monero", "--nicehash", "xmrig"}

// Programs that are handed those words when someone is looking for a miner.
var readers = map[string]bool{"grep": true, "pgrep": true, "pkill": true, "ps": true, "journalctl": true, "less": true,
	"tail": true, "cat": true, "vim": true, "nano": true, "find": true}

var kernelThread = regexp.MustCompile(`^(?:(?:kworker|ksoftirqd|migration|jbd2|cpuhp|idle_inject)/[\w:+.-]+|kthreadd|kswapd\d+|rcu_(?:sched|preempt|bh|gp|par_gp)|khugepaged|kdevtmpfs|kauditd|kblockd)$`)

// Analyze returns the indicators a process shows on its own. ancestors are its
// parent and grandparent; replaced says that a new file now sits where a deleted
// executable was, as after an upgrade.
func Analyze(p watch.Process, ancestors []watch.Process, replaced bool) []string {
	if p.Exe == "" {
		return nil // a kernel thread, or a process that has gone
	}
	var out []string
	// runc re-executes itself from memory for every container it starts.
	deleted := p.Deleted && !replaced && !(strings.HasPrefix(p.Exe, "/memfd:runc_cloned") && strings.HasPrefix(p.Comm, "runc"))
	if deleted || inTemp(p.Exe) {
		out = append(out, TempOrDeletedExe)
	}
	if shells[p.Comm] || shells[path.Base(p.Exe)] {
		for _, a := range ancestors {
			if isService(a.Comm) {
				out = append(out, ShellFromService)
				break
			}
			if !shells[a.Comm] {
				break
			}
		}
	}
	system := strings.HasPrefix(p.Exe, "/usr/") || strings.HasPrefix(p.Exe, "/bin/")
	if !(system && readers[path.Base(p.Exe)]) {
		line := strings.ToLower(strings.Join(p.Args, " "))
		if slices.ContainsFunc(minerMarkers, func(m string) bool { return strings.Contains(line, m) }) {
			out = append(out, MinerCommandLine)
		}
	}
	bracketed := len(p.Args) > 0 && strings.HasPrefix(p.Args[0], "[") && strings.HasSuffix(strings.TrimSpace(p.Args[0]), "]")
	if bracketed || kernelThread.MatchString(p.Comm) {
		out = append(out, FakeKernelThread)
	}
	return out
}

func inTemp(exe string) bool {
	return strings.HasPrefix(exe, "/tmp/") || strings.HasPrefix(exe, "/var/tmp/") || strings.HasPrefix(exe, "/dev/shm/")
}
