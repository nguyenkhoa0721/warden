//go:build lab

package runtime

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/firewall"
)

const (
	labSSHNS     = "warden-ssh"
	labDropInDir = "/run/systemd/system/ssh.socket.d"
	labDropIn    = labDropInDir + "/zz-warden-lab.conf"
)

// TestLabSocketActivatedSSH finds sshd's ports on a machine where systemd
// holds the socket and sshd -T cannot run, and checks what the firewall then
// accepts.
//
// It adds port 2222 to the machine's ssh.socket and takes it away again, so it
// runs only when WARDEN_LAB_SSH is set, on a disposable Ubuntu machine with
// socket activation. The firewall itself is loaded in a network namespace.
func TestLabSocketActivatedSSH(t *testing.T) {
	fwBin := os.Getenv("WARDEN_FW")
	if os.Getuid() != 0 || fwBin == "" || os.Getenv("WARDEN_LAB_SSH") == "" {
		t.Skip("needs root, WARDEN_FW and WARDEN_LAB_SSH on a disposable machine")
	}
	if ports := os.Getenv("WARDEN_LAB_PORTS"); ports != "" {
		enforceInNamespace(t, fwBin, ports)
		return
	}
	ctx := context.Background()
	state := func(unit string) string {
		out, _ := exec.Command("systemctl", "is-active", unit).Output()
		return strings.TrimSpace(string(out))
	}
	if state("ssh.socket") != "active" || state("ssh.service") != "inactive" {
		t.Skip("sshd is not socket activated and idle here")
	}
	_, err := os.Stat("/run/sshd")
	hadRunDir := err == nil

	// Whatever happens below, SSH is left as it was found.
	t.Cleanup(func() {
		_ = os.Remove(labDropIn)
		_ = os.Remove(labDropInDir)
		output(t, "systemctl", "daemon-reload")
		output(t, "systemctl", "stop", "ssh.service")
		output(t, "systemctl", "restart", "ssh.socket")
		if hadRunDir {
			_ = os.Mkdir("/run/sshd", 0o755)
		}
		if state("ssh.socket") != "active" || state("ssh.service") != "inactive" {
			t.Errorf("SSH was not restored: socket %s, service %s", state("ssh.socket"), state("ssh.service"))
		}
		t.Logf("restored: %s", strings.TrimSpace(output(t, "systemctl", "show", "ssh.socket", "-p", "Listen")))
	})
	if err := os.MkdirAll(labDropInDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(labDropIn, []byte("[Socket]\nListenStream=2222\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	output(t, "systemctl", "daemon-reload")
	output(t, "systemctl", "restart", "ssh.socket")
	if err := os.Remove("/run/sshd"); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}

	if got := configuredPorts(ctx); got != nil {
		t.Fatalf("sshd -T was expected to fail, it says %v", got)
	}
	ssh := &sshdPorts{}
	listen := ssh.addrs(ctx, true)
	ports := sshPorts(listen)
	t.Logf("listening: %v, ports %v", listen, ports)
	if !slices.Equal(ports, []uint16{22, 2222}) {
		t.Fatalf("ports %v", ports)
	}
	if got := LocalSSHPorts(ctx); !slices.Equal(got, ports) {
		t.Fatalf("LocalSSHPorts %v", got)
	}

	before := output(t, "nft", "list", "tables")
	output(t, "ip", "netns", "add", labSSHNS)
	defer func() {
		output(t, "ip", "netns", "del", labSSHNS)
		if after := output(t, "nft", "list", "tables"); after != before {
			t.Errorf("the machine's own tables changed:\n%s\n%s", before, after)
		}
	}()
	output(t, "ip", "-n", labSSHNS, "link", "set", "lo", "up")
	list := make([]string, len(ports))
	for i, p := range ports {
		list[i] = strconv.Itoa(int(p))
	}
	cmd := exec.Command("ip", "netns", "exec", labSSHNS, os.Args[0], "-test.run=^TestLabSocketActivatedSSH$", "-test.v", "-test.timeout=2m")
	cmd.Env = append(os.Environ(), "WARDEN_LAB_PORTS="+strings.Join(list, ","))
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		t.Error(err)
	}

	// The address the tunnel would dial really answers as sshd.
	conn, err := net.DialTimeout("tcp", dialAddr(listen[0]).String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	banner, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || !strings.HasPrefix(banner, "SSH-") {
		t.Fatalf("banner %q: %v", banner, err)
	}
	// Now the daemon runs and holds the sockets too.
	if got := ssh.ports(ctx, true); !slices.Equal(got, ports) {
		t.Errorf("with the daemon running: %v", got)
	}
}

func enforceInNamespace(t *testing.T, fwBin, list string) {
	var ports []uint16
	for _, s := range strings.Split(list, ",") {
		p, err := strconv.ParseUint(s, 10, 16)
		if err != nil {
			t.Fatal(err)
		}
		ports = append(ports, uint16(p))
	}
	ctx := context.Background()
	local := firewall.Access{SSHPorts: ports}
	fw, err := firewall.New(firewall.Options{StateDir: t.TempDir(), RollbackBinary: fwBin,
		NetworkNamespace: "/run/netns/" + labSSHNS, LocalAccess: func() firewall.Access { return local }})
	if err != nil {
		t.Fatal(err)
	}
	policy := func(revision uint64, sshPort uint32) *wardenv1.ApplyFirewall {
		return &wardenv1.ApplyFirewall{Spec: &wardenv1.FirewallSpec{
			Revision: revision, Mode: wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE,
			Protected: &wardenv1.ProtectedAccess{HubCidrs: []string{"192.0.2.1/32"}, AdminCidrs: []string{"192.0.2.2/32"}, SshPort: sshPort},
		}}
	}
	if _, err := fw.Apply(ctx, policy(1, 2200)); !errors.Is(err, firewall.ErrLockout) {
		t.Fatalf("the wrong port: %v", err)
	} else {
		t.Logf("port 2200 refused: %v", err)
	}
	local = firewall.Access{}
	if _, err := fw.Apply(ctx, policy(1, 22)); !errors.Is(err, firewall.ErrSSHPortUnknown) {
		t.Fatalf("an unknown port: %v", err)
	}
	local = firewall.Access{SSHPorts: ports}
	if _, err := fw.Apply(ctx, policy(1, 22)); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fw.Rollback(ctx, 1) }()
	if err := fw.Confirm(ctx, 1); err != nil {
		t.Fatal(err)
	}
	t.Log("port 22 accepted and confirmed")

	var events []string
	moved := &closedSSH{status: fw.Status, ports: func(context.Context) []uint16 { return ports },
		emit: func(e *wardenv1.Event) { events = append(events, e.Attributes["reason"]) }}
	if err := moved.check(ctx); err != nil || len(events) != 1 || !strings.Contains(events[0], "2222") {
		t.Fatalf("events %q: %v", events, err)
	}

	err = fw.Isolate(ctx, &wardenv1.IsolateServer{KeepHubCidrs: []string{"192.0.2.1/32"}, HubPort: 443,
		KeepAdminCidrs: []string{"192.0.2.2/32"}, SshPort: 2200})
	if err != nil {
		t.Fatal(err)
	}
	rules := output(t, "nft", "list", "table", "inet", "warden_isolate")
	// Both admin rules, in and out, name a set that holds all three ports.
	sets := regexp.MustCompile(`set (\w+) \{\s+type inet_service\s+flags interval\s+elements = \{ 22, 2200, 2222 \}`)
	var named []string
	for _, m := range sets.FindAllStringSubmatch(rules, -1) {
		named = append(named, m[1])
	}
	uses := 0
	for _, line := range strings.Split(rules, "\n") {
		for _, set := range named {
			if strings.Contains(line, "addr 192.0.2.2 tcp") && strings.Contains(line, "port @"+set+" ") {
				uses++
			}
		}
	}
	if uses != 2 {
		t.Errorf("isolation keeps the ports on %d rules:\n%s", uses, rules)
	}
	if err := fw.Release(ctx); err != nil {
		t.Fatal(err)
	}
}
