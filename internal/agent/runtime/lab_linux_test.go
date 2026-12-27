//go:build lab

package runtime

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/firewall"
	"warden/internal/pki"
)

const labNS = "warden-rt"

func output(t *testing.T, name string, args ...string) string {
	t.Helper()
	b, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, b)
	}
	return string(b)
}

// TestLabFootprint runs the real agent for a minute, with its own modules, in
// a network namespace of its own, and measures what it costs.
//
// It needs root, and WARDEN_AGENT and WARDEN_FW naming the built binaries.
func TestLabFootprint(t *testing.T) {
	agentBin, fwBin := os.Getenv("WARDEN_AGENT"), os.Getenv("WARDEN_FW")
	if os.Getuid() != 0 || agentBin == "" || fwBin == "" {
		t.Skip("needs root, WARDEN_AGENT and WARDEN_FW")
	}
	if os.Getenv("WARDEN_LAB_NS") == "" {
		// Everything, the fake hub included, runs inside the namespace.
		before := output(t, "nft", "list", "tables")
		output(t, "ip", "netns", "add", labNS)
		defer func() {
			output(t, "ip", "netns", "del", labNS)
			if after := output(t, "nft", "list", "tables"); after != before {
				t.Errorf("the machine's own tables changed:\n%s\n%s", before, after)
			}
		}()
		output(t, "ip", "-n", labNS, "link", "set", "lo", "up")
		cmd := exec.Command("ip", "netns", "exec", labNS, os.Args[0], "-test.run=^TestLabFootprint$", "-test.v", "-test.timeout=5m")
		cmd.Env = append(os.Environ(), "WARDEN_LAB_NS=1")
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		return
	}

	h := newHarness(t, false)
	fingerprint := pki.Fingerprint(h.ca.Certificate())
	enroll := exec.Command(agentBin, "enroll", "--hub", h.hub.enroll, "--ca-fingerprint",
		hex.EncodeToString(fingerprint[:]), "--token-stdin", "--state-dir", h.dir)
	enroll.Stdin = strings.NewReader("token\n")
	if b, err := enroll.CombinedOutput(); err != nil {
		t.Fatalf("enroll: %v: %s", err, b)
	}

	// A confirmed ruleset, so that the firewall module has work to watch.
	fw, err := firewall.New(firewall.Options{StateDir: h.dir, RollbackBinary: fwBin, NetworkNamespace: "/run/netns/" + labNS})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	_, err = fw.Apply(ctx, &wardenv1.ApplyFirewall{Spec: &wardenv1.FirewallSpec{
		Revision: 1, Mode: wardenv1.FirewallMode_FIREWALL_MODE_OBSERVE,
		Protected: &wardenv1.ProtectedAccess{HubCidrs: []string{"127.0.0.1/32"}, AdminCidrs: []string{"192.0.2.2/32"}, SshPort: 22},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := fw.Confirm(ctx, 1); err != nil {
		t.Fatal(err)
	}

	logFile, err := os.Create(t.TempDir() + "/agent.log")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(agentBin, "run", "--state-dir", h.dir)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	defer func() {
		_ = cmd.Process.Kill()
		if b, err := os.ReadFile(logFile.Name()); err == nil {
			t.Logf("agent log:\n%s", b)
		}
	}()
	h.hub.connected()
	pid := cmd.Process.Pid

	// What it costs to start and take the first baselines, then at rest.
	<-time.After(15 * time.Second)
	startCPU := cpuTime(t, pid)
	peak := 0
	const window = 60 * time.Second
	begin := time.Now()
	for time.Since(begin) < window {
		<-time.After(time.Second)
		peak = max(peak, statusKB(t, pid, "VmRSS"))
	}
	used := cpuTime(t, pid) - startCPU
	percent := 100 * used.Seconds() / time.Since(begin).Seconds()
	t.Logf("start: %v CPU in the first 15 s", startCPU)
	t.Logf("rest: %v CPU in %v = %.3f%% of a core", used, window, percent)
	t.Logf("memory: RSS %d kB now, %d kB highest sampled, %d kB high water mark (RssAnon %d kB, RssFile %d kB)",
		statusKB(t, pid, "VmRSS"), peak, statusKB(t, pid, "VmHWM"), statusKB(t, pid, "RssAnon"), statusKB(t, pid, "RssFile"))
	if peak > 50*1024 {
		t.Errorf("RSS %d kB is over the 50 MB budget", peak)
	}
	if percent > 1 {
		t.Errorf("CPU %.3f%% is over the budget of 1%%", percent)
	}
	h.hub.mu.Lock()
	for _, m := range h.hub.log {
		if hb := m.GetHeartbeat(); hb != nil {
			for _, s := range hb.Modules {
				if !s.Healthy {
					t.Logf("unhealthy module %s: %s", s.Name, s.Detail)
				}
			}
		}
	}
	if last := h.hub.log[len(h.hub.log)-1]; last != nil {
		t.Logf("%d messages, %d events received", len(h.hub.log), len(h.hub.events))
	}
	var modules []string
	for _, m := range h.hub.log {
		if hb := m.GetHeartbeat(); hb != nil && len(hb.Modules) > len(modules) {
			modules = modules[:0]
			for _, s := range hb.Modules {
				modules = append(modules, fmt.Sprintf("%s=%v", s.Name, s.Healthy))
			}
		}
	}
	t.Logf("modules: %v", modules)
	h.hub.mu.Unlock()

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	stopped := time.Now()
	select {
	case err := <-exited:
		t.Logf("stopped in %v", time.Since(stopped))
		if err != nil {
			t.Errorf("exit: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("did not stop within 10 seconds")
	}
	if !strings.Contains(output(t, "nft", "list", "tables"), "inet warden") {
		t.Error("stopping the agent removed the firewall")
	}
}

func cpuTime(t *testing.T, pid int) time.Duration {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		t.Fatal(err)
	}
	// Fields after the command name, which may hold spaces.
	f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
	user, _ := strconv.Atoi(f[11])
	system, _ := strconv.Atoi(f[12])
	return time.Duration(user+system) * 10 * time.Millisecond
}

func statusKB(t *testing.T, pid int, key string) int {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, key+":"); ok {
			n, _ := strconv.Atoi(strings.Fields(rest)[0])
			return n
		}
	}
	return 0
}
