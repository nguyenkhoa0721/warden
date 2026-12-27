//go:build lab

package runtime

import (
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"testing"
	"time"
)

// TestLabOnlyTheRealSSHD starts a real sshd beside processes that only look
// like one, and reads them with the capabilities the agent's unit keeps.
//
// It needs root and WARDEN_LAB_SSH=1. It listens on three spare ports and
// leaves the machine's own SSH alone.
func TestLabOnlyTheRealSSHD(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("WARDEN_LAB_SSH") == "" {
		t.Skip("needs root and WARDEN_LAB_SSH=1")
	}
	const real, asUser, elsewhere = 2291, 2292, 2293
	if os.Getenv("WARDEN_LAB_CAPS") == "" {
		// The test binary under the unit's capability set.
		cmd := exec.Command("systemd-run", "--wait", "--pipe", "--collect", "--unit=warden-lab-caps",
			"-p", "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_ADMIN CAP_SYS_PTRACE CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE CAP_CHOWN CAP_KILL CAP_NET_BIND_SERVICE",
			"--setenv=WARDEN_LAB_SSH=1", "--setenv=WARDEN_LAB_CAPS=1", os.Args[0], "-test.run=^TestLabOnlyTheRealSSHD$", "-test.v")
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		unit := func(name string, args ...string) {
			t.Helper()
			output(t, "systemd-run", append([]string{"--collect", "--unit=" + name}, args...)...)
			t.Cleanup(func() { _ = exec.Command("systemctl", "stop", name).Run() })
		}
		if _, err := os.Stat("/run/sshd"); err != nil {
			output(t, "mkdir", "-m", "0755", "/run/sshd")
			t.Cleanup(func() { _ = os.Remove("/run/sshd") })
		}
		unit("warden-lab-sshd", "/usr/sbin/sshd", "-D", "-p", strconv.Itoa(real))
		// The same name and the same code, from a place anyone could write.
		fake, err := os.CreateTemp("", "fake")
		if err != nil {
			t.Fatal(err)
		}
		dir := fake.Name() + ".d"
		_ = fake.Close()
		_ = os.Remove(fake.Name())
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		self, err := os.Open(os.Args[0])
		if err != nil {
			t.Fatal(err)
		}
		defer self.Close()
		out, err := os.OpenFile(dir+"/sshd", os.O_CREATE|os.O_WRONLY, 0o755)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(out, self); err != nil {
			t.Fatal(err)
		}
		if err := out.Close(); err != nil {
			t.Fatal(err)
		}
		for name, port := range map[string]int{"warden-lab-fake-user": asUser, "warden-lab-fake-root": elsewhere} {
			args := []string{"--setenv=WARDEN_LAB_LISTEN=" + strconv.Itoa(port)}
			if port == asUser {
				args = append(args, "--uid=nobody")
			}
			unit(name, append(args, dir+"/sshd", "-test.run=^TestLabFakeListener$")...)
		}
		for _, port := range []int{real, asUser, elsewhere} {
			waitFor(t, "port "+strconv.Itoa(port), func() bool {
				c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), time.Second)
				if err == nil {
					_ = c.Close()
				}
				return err == nil
			})
		}
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		return
	}

	open, err := listeningSockets()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int]listener{}
	for _, l := range open {
		if p := int(l.addr.Port()); p == real || p == asUser || p == elsewhere {
			l.daemon = l.daemon || seen[p].daemon
			seen[p] = l
		}
	}
	if !seen[real].daemon || !seen[real].root {
		t.Errorf("the real sshd: %+v", seen[real])
	}
	if seen[asUser].daemon || seen[asUser].root {
		t.Errorf("a user's process: %+v", seen[asUser])
	}
	if seen[elsewhere].daemon || !seen[elsewhere].root {
		t.Errorf("root's program elsewhere: %+v", seen[elsewhere])
	}
	ports := (&sshdPorts{}).ports(context.Background(), true)
	if !slices.Contains(ports, real) || slices.Contains(ports, asUser) || slices.Contains(ports, elsewhere) {
		t.Errorf("ports %v", ports)
	}
	t.Logf("ports %v", ports)
}

// TestLabFakeListener is what the fakes above run.
func TestLabFakeListener(t *testing.T) {
	port := os.Getenv("WARDEN_LAB_LISTEN")
	if port == "" {
		t.Skip("only as a fake in TestLabOnlyTheRealSSHD")
	}
	l, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		_ = c.Close()
	}
}
