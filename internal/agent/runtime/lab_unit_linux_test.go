//go:build lab

package runtime

import (
	"encoding/hex"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"warden/internal/pki"
)

const labUnit = "warden-lab-watchdog"

// TestLabUnderSystemd runs the real agent as a unit with the limits and the
// watchdog of the shipped one, and checks that systemd never has to kill it.
// It needs root, systemd, WARDEN_AGENT and WARDEN_UNIT, the shipped unit.
func TestLabUnderSystemd(t *testing.T) {
	agentBin := os.Getenv("WARDEN_AGENT")
	if os.Getuid() != 0 || agentBin == "" || os.Getenv("WARDEN_UNIT") == "" {
		t.Skip("needs root, WARDEN_AGENT and WARDEN_UNIT")
	}
	shipped, err := os.ReadFile(os.Getenv("WARDEN_UNIT"))
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, false)
	// Under the unit's sandbox only its runtime directory is sure to be
	// writable, so the state lives there.
	h.dir = "/run/warden/state"
	if err := os.MkdirAll("/run/warden", 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll("/run/warden") })
	fingerprint := pki.Fingerprint(h.ca.Certificate())
	enroll := exec.Command(agentBin, "enroll", "--hub", h.hub.enroll, "--ca-fingerprint",
		hex.EncodeToString(fingerprint[:]), "--token-stdin", "--state-dir", h.dir)
	enroll.Stdin = strings.NewReader("token\n")
	if b, err := enroll.CombinedOutput(); err != nil {
		t.Fatalf("enroll: %v: %s", err, b)
	}
	var unit []string
	for _, line := range strings.Split(string(shipped), "\n") {
		key, _, _ := strings.Cut(line, "=")
		switch key {
		case "ExecStart":
			line = "ExecStart=" + agentBin + " run --state-dir " + h.dir + "\nEnvironment=GOTRACEBACK=all\nRuntimeDirectoryPreserve=yes"
		case "ExecStartPre", "EnvironmentFile", "OnFailure", "Conflicts", "Restart", "StateDirectory", "StateDirectoryMode", "After", "Wants":
			continue
		}
		unit = append(unit, line)
	}
	path := "/run/systemd/system/" + labUnit + ".service"
	if err := os.WriteFile(path, []byte(strings.Join(unit, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		t.Logf("journal:\n%s", output(t, "sh", "-c", "journalctl -u "+labUnit+" --since -5min -o cat | grep -E 'level=|Watchdog|SIG|^goroutine|^warden/' | head -150"))
		_ = exec.Command("systemctl", "stop", labUnit).Run()
		_ = exec.Command("systemctl", "reset-failed", labUnit).Run()
		_ = os.Remove(path)
		output(t, "systemctl", "daemon-reload")
	})
	output(t, "systemctl", "daemon-reload")
	output(t, "systemctl", "start", labUnit)
	group := "/sys/fs/cgroup/system.slice/" + labUnit + ".service/"
	for i := range 13 {
		<-time.After(10 * time.Second)
		state := strings.TrimSpace(output(t, "systemctl", "show", labUnit, "-p", "ActiveState", "-p", "NRestarts", "-p", "WatchdogTimestamp", "-p", "Result", "--value"))
		cpu, _ := os.ReadFile(group + "cpu.stat")
		memory, _ := os.ReadFile(group + "memory.current")
		var usage []string
		for _, line := range strings.Split(string(cpu), "\n") {
			if strings.HasPrefix(line, "usage_usec") || strings.HasPrefix(line, "nr_throttled") {
				usage = append(usage, line)
			}
		}
		t.Logf("%ds: %q memory %s %v", (i+1)*10, state, strings.TrimSpace(string(memory)), usage)
		if !strings.Contains(state, "active") || strings.Contains(state, "watchdog") {
			t.Fatal("the unit did not stay up")
		}
	}
}
