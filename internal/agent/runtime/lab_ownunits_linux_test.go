//go:build lab

package runtime

import (
	"context"
	"log/slog"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/firewall"
	"warden/internal/agent/update"
	"warden/internal/agent/watch"
	"warden/internal/agent/watch/jobs"
)

// TestLabOwnUnitsAreNotNewJobs has systemd write the agent's two kinds of
// timers and looks at what the job watcher makes of them.
//
// It needs root and WARDEN_FW. The ruleset goes into its own namespace.
func TestLabOwnUnitsAreNotNewJobs(t *testing.T) {
	fwBin := os.Getenv("WARDEN_FW")
	if os.Getuid() != 0 || fwBin == "" {
		t.Skip("needs root and WARDEN_FW")
	}
	if _, err := os.Stat("/run/systemd/transient/" + update.GuardUnit + ".timer"); err == nil {
		t.Skip("an update is pending on this machine")
	}
	const ns, other = "wlown", "warden-fw-rollback-990001x"
	output(t, "ip", "netns", "add", ns)
	t.Cleanup(func() { output(t, "ip", "netns", "del", ns) })
	ctx := context.Background()
	own := NewOwnWrites(t.TempDir())

	fsys, err := watch.OpenFS("/")
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()
	watcher := jobs.New(fsys, &watch.MemoryBaseline{}, time.Now, slog.New(slog.DiscardHandler))
	var got []string
	emit := own.filter(func(ev *wardenv1.Event) {
		if strings.Contains(ev.Subject, "warden-") {
			got = append(got, ev.Kind+" "+ev.Subject)
		}
	})
	check := func(step string, want ...string) {
		t.Helper()
		got = nil
		if err := watcher.Check(ctx, emit); err != nil {
			t.Fatal(err)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: reported %q, want %q", step, got, want)
		}
	}
	check("baseline")

	var announced []string
	fw, err := firewall.New(firewall.Options{StateDir: t.TempDir(), RollbackBinary: fwBin, NetworkNamespace: "/run/netns/" + ns,
		TimerStarted: func(unit string, within time.Duration) {
			announced = append(announced, unit)
			if err := own.CreatedUnit(unit, within+unitSlack); err != nil {
				t.Error(err)
			}
		}})
	if err != nil {
		t.Fatal(err)
	}
	const revision = 990001
	if _, err := fw.Apply(ctx, &wardenv1.ApplyFirewall{Spec: &wardenv1.FirewallSpec{
		Revision: revision, Mode: wardenv1.FirewallMode_FIREWALL_MODE_OBSERVE,
		Protected: &wardenv1.ProtectedAccess{HubCidrs: []string{"127.0.0.1/32"}, AdminCidrs: []string{"192.0.2.2/32"}, SshPort: 22},
	}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fw.Rollback(ctx, revision) })
	guard := announcedTimer{update.SystemdTimer{}, own}
	if err := guard.Arm(ctx, time.Hour, "/bin/true"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = guard.Disarm(ctx) })
	output(t, "systemd-run", "--collect", "--unit="+other, "--on-active=1h", "/bin/true")
	t.Cleanup(func() { _ = exec.Command("systemctl", "stop", other+".timer").Run() })

	check("armed", "job.added /run/systemd/transient/"+other+".service", "job.added /run/systemd/transient/"+other+".timer")
	if err := fw.Confirm(ctx, revision); err != nil {
		t.Fatal(err)
	}
	if err := guard.Disarm(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	check("disarmed")
	t.Logf("announced %v", announced)
}
