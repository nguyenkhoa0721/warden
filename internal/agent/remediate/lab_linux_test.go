//go:build lab

package remediate_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"warden/internal/agent/remediate"
)

// These run on a disposable machine, as root, against the real systemd. They
// create their own units, job files and, under the home of the user named by
// WARDEN_LAB_USER, authorized keys; nothing else of the machine's is changed.

func labRemediator(t *testing.T, pending ...string) *remediate.Remediator {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	state := os.Getenv("STATE_DIRECTORY")
	if state == "" {
		state = t.TempDir()
	}
	return remediate.New(remediate.Options{
		StateDir: state, Systemd: remediate.NewSystemd(), Poll: 200 * time.Millisecond,
		Pending: func(context.Context) (string, []string, error) { return "apt", pending, nil },
	})
}

func labWrite(t *testing.T, p, content string, uid int) string {
	t.Helper()
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(p) })
	if err := os.Chown(p, uid, -1); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte(content))
	return hex.EncodeToString(h[:])
}

func systemctl(args ...string) string {
	out, _ := exec.Command("/usr/bin/systemctl", args...).CombinedOutput()
	return strings.TrimSpace(string(out))
}

func TestLabRemoveUnit(t *testing.T) {
	r := labRemediator(t)
	const unit = "labrem-job.service"
	p := "/etc/systemd/system/" + unit
	sum := labWrite(t, p, "[Service]\nExecStart=/usr/bin/sleep 600\n[Install]\nWantedBy=multi-user.target\n", 0)
	link := "/etc/systemd/system/multi-user.target.wants/" + unit
	// Enabled by hand: systemctl enable may not write inside the sandbox.
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(link); systemctl("stop", unit); systemctl("daemon-reload") })
	systemctl("daemon-reload")
	systemctl("start", unit)
	if got := systemctl("is-active", unit); got != "active" {
		t.Fatal("unit not running:", got)
	}
	report, err := r.RemoveJob(context.Background(), p, sum)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Stopped || !report.Disabled || report.Note != "" {
		t.Errorf("%+v", report)
	}
	if got := systemctl("is-active", unit); got == "active" {
		t.Error("still running")
	}
	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Error("still enabled")
	}
}

func TestLabRemoveOthersJobs(t *testing.T) {
	r := labRemediator(t)
	u, err := user.Lookup(os.Getenv("WARDEN_LAB_USER"))
	if err != nil {
		t.Skip("set WARDEN_LAB_USER")
	}
	uid, _ := strconv.Atoi(u.Uid)
	// A sticky directory owned by neither root nor the job's owner, as at's is.
	const spool = "/var/spool/cron/atjobs"
	if _, err := os.Stat(spool); os.IsNotExist(err) {
		if err := os.MkdirAll(spool, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Remove(spool) })
		if err := os.Chmod(spool, 0o770|os.ModeSticky); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(spool, 1, 1); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{spool + "/labrem", "/etc/cron.d/labrem", "/var/spool/cron/crontabs/labrem"} {
		sum := labWrite(t, p, "# lab\n", uid)
		if _, err := r.RemoveJob(context.Background(), p, sum); err != nil {
			t.Error(p, err)
		}
	}
}

func TestLabRemoveKey(t *testing.T) {
	r := labRemediator(t)
	u, err := user.Lookup(os.Getenv("WARDEN_LAB_USER"))
	if err != nil {
		t.Skip("set WARDEN_LAB_USER")
	}
	line, fp := key(t)
	p := filepath.Join(u.HomeDir, ".ssh/authorized_keys")
	before, err := os.Stat(p)
	if err != nil {
		t.Skip("make an authorized_keys for the lab user")
	}
	data := read(t, p)
	if err := os.WriteFile(p, []byte(data+line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.RemoveSSHKey(context.Background(), u.Username, fp); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(p)
	if read(t, p) != data || after.Mode() != before.Mode() {
		t.Error("file differs", after.Mode())
	}
	if got, want := owner(after), owner(before); got != want {
		t.Error("owner", got, want)
	}
}

// Names a package that is not installed, which --only-upgrade skips: apt runs
// for real and changes nothing.
func TestLabUpdatePackages(t *testing.T) {
	r := labRemediator(t, "sl")
	for range 2 { // the second finds the unit the first left behind
		if _, err := r.UpdatePackages(context.Background(), nil); err != nil {
			t.Fatal(err)
		}
	}
	busy, err := r.PackagesBusy(context.Background())
	if err != nil || busy {
		t.Error(busy, err)
	}
	t.Cleanup(func() { systemctl("stop", remediate.UpdateUnit) })

	// A run that fails says so.
	r = labRemediator(t, "no-such-package-labrem")
	if _, err := r.UpdatePackages(context.Background(), nil); err == nil {
		t.Error("an impossible installation succeeded")
	}
	systemctl("reset-failed", remediate.UpdateUnit)
}

// Asks apt for a dependency that is already current, which would mark it as
// installed by hand, and checks that it is still a dependency afterwards.
func TestLabUpdateKeepsAutoMark(t *testing.T) {
	marked := func() map[string]bool {
		out, err := exec.Command("/usr/bin/apt-mark", "showauto").Output()
		if err != nil {
			t.Fatal(err)
		}
		set := map[string]bool{}
		for _, n := range strings.Fields(string(out)) {
			set[n] = true
		}
		return set
	}
	upgradable, err := exec.Command("/usr/bin/apt", "list", "--upgradable").Output()
	if err != nil {
		t.Fatal(err)
	}
	name := ""
	for n := range marked() {
		if strings.HasPrefix(n, "lib") && !strings.Contains(n, ":") && !strings.Contains(string(upgradable), n+"/") {
			name = n
			break
		}
	}
	if name == "" {
		t.Skip("no current automatically installed library")
	}
	r := labRemediator(t, name)
	t.Cleanup(func() { systemctl("stop", remediate.UpdateUnit) })
	if _, err := r.UpdatePackages(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if !marked()[name] {
		t.Errorf("%s is now marked as installed by hand", name)
	}
}

func owner(i os.FileInfo) uint32 { return i.Sys().(*syscall.Stat_t).Uid }
