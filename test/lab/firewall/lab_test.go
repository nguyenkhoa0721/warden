//go:build lab

package firewalllab

import (
	"bufio"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/firewall"
)

const (
	srvNS, extNS, ctrNS = "wfw-srv", "wfw-ext", "wfw-ctr"

	srv     = "198.51.100.1"
	srv6    = "2001:db8::1"
	outside = "198.51.100.2" // an unknown source, and the hub
	admin   = "198.51.100.3"
	bridge  = "br-0123456789ab"
	ctrAddr = "172.30.0.2"
)

func sh(args ...string) (string, error) {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	return string(out), err
}

func must(line string) {
	if out, err := sh(strings.Fields(line)...); err != nil {
		panic(line + ": " + out)
	}
}

func cleanNamespaces() {
	for _, ns := range []string{srvNS, extNS, ctrNS} {
		pids, _ := sh("ip", "netns", "pids", ns)
		for _, p := range strings.Fields(pids) {
			_, _ = sh("kill", "-9", p)
		}
		_, _ = sh("ip", "netns", "del", ns)
	}
}

func topology() {
	cleanNamespaces()
	for _, ns := range []string{srvNS, extNS, ctrNS} {
		must("ip netns add " + ns)
		must("ip -n " + ns + " link set lo up")
	}
	s, e, c := "ip -n "+srvNS+" ", "ip -n "+extNS+" ", "ip -n "+ctrNS+" "
	must(s + "link add wan0 type veth peer name e0 netns " + extNS)
	must(s + "addr add " + srv + "/24 dev wan0")
	must(s + "addr add " + srv6 + "/64 dev wan0 nodad")
	must(s + "link set wan0 up")
	must(e + "addr add " + outside + "/24 dev e0")
	must(e + "addr add " + admin + "/24 dev e0")
	must(e + "addr add 2001:db8::2/64 dev e0 nodad")
	must(e + "link set e0 up")
	// The mesh, stood in for by a veth with the interface name.
	must(s + "link add wg-warden type veth peer name w0 netns " + extNS)
	must(s + "addr add 10.90.0.1/24 dev wg-warden")
	must(s + "link set wg-warden up")
	must(e + "addr add 10.90.0.2/24 dev w0")
	must(e + "link set w0 up")
	// A container on a bridge named as Docker names its own.
	must(s + "link add " + bridge + " type bridge")
	must(s + "addr add 172.30.0.1/24 dev " + bridge)
	must(s + "link set " + bridge + " up")
	must(s + "link add vc0 type veth peer name c0 netns " + ctrNS)
	must(s + "link set vc0 master " + bridge)
	must(s + "link set vc0 up")
	must(c + "addr add " + ctrAddr + "/24 dev c0")
	must(c + "link set c0 up")
	must(c + "route add default via 172.30.0.1")
	must(e + "route add 172.30.0.0/24 via " + srv)
	must("ip netns exec " + srvNS + " sysctl -qw net.ipv4.ip_forward=1")
}

func TestMain(m *testing.M) {
	if r := os.Getenv("WFW_ROLE"); r != "" {
		role(r)
		return
	}
	if os.Getenv("WFW_INNER") != "" || os.Getenv("WFW_HOST") != "" {
		os.Exit(m.Run())
	}
	if os.Geteuid() != 0 {
		panic("lab tests need root")
	}
	topology()
	self, _ := os.Executable()
	cmd := exec.Command("ip", append([]string{"netns", "exec", srvNS, self}, os.Args[1:]...)...)
	cmd.Env = append(os.Environ(), "WFW_INNER=1")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	err := cmd.Run()
	cleanNamespaces()
	if err != nil {
		os.Exit(1)
	}
}

// inNS builds a command running the test binary in a role, in a namespace.
// An empty namespace means the one the test is in.
func inNS(ns, roleName string, args ...string) *exec.Cmd {
	self, _ := os.Executable()
	var cmd *exec.Cmd
	if ns == "" {
		cmd = exec.Command(self, args...)
	} else {
		cmd = exec.Command("ip", append([]string{"netns", "exec", ns, self}, args...)...)
	}
	cmd.Env = append(os.Environ(), "WFW_ROLE="+roleName)
	cmd.Stderr = os.Stderr
	return cmd
}

type proc struct {
	in    io.WriteCloser
	lines *bufio.Scanner
	cmd   *exec.Cmd
}

func start(t *testing.T, cmd *exec.Cmd) *proc {
	t.Helper()
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	p := &proc{in, bufio.NewScanner(out), cmd}
	if got := p.line(); got != "ready" {
		t.Fatalf("%v: %q", cmd.Args, got)
	}
	return p
}

func (p *proc) line() string {
	p.lines.Scan()
	return p.lines.Text()
}

func (p *proc) say(s string) string {
	_, _ = io.WriteString(p.in, s+"\n")
	return p.line()
}

func servers(t *testing.T) {
	t.Helper()
	start(t, inNS("", "serve", ":22", ":80", ":5432", ":9000", ":7001"))
	start(t, inNS(extNS, "serve", ":443", ":7000"))
	start(t, inNS(ctrNS, "serve", ":80"))
}

func open(ns, source, destination string) bool {
	return inNS(ns, "dial", source, destination).Run() == nil
}

type probe struct {
	name, ns, source, destination string
	open                          bool
}

func expect(t *testing.T, probes ...probe) {
	t.Helper()
	for _, p := range probes {
		if got := open(p.ns, p.source, p.destination); got != p.open {
			t.Errorf("%s: open=%v, want %v", p.name, got, p.open)
		}
	}
}

func options(state string) firewall.Options {
	return firewall.Options{
		StateDir:         state,
		RollbackBinary:   os.Getenv("WARDEN_FW"),
		NetworkNamespace: "/run/netns/" + srvNS,
	}
}

func manager(t *testing.T) (*firewall.Manager, string) {
	t.Helper()
	if os.Getenv("WFW_HOST") != "" {
		t.Skip("needs its own namespace")
	}
	_, _ = sh("nft", "delete", "table", "inet", "warden")
	_, _ = sh("nft", "delete", "table", "inet", "warden_isolate")
	dir := t.TempDir()
	m, err := firewall.New(options(dir))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = sh("nft", "delete", "table", "inet", "warden")
		_, _ = sh("nft", "delete", "table", "inet", "warden_isolate")
		_, _ = sh("sh", "-c", "systemctl stop 'warden-fw-rollback-*.timer'")
	})
	return m, dir
}

func rule(path wardenv1.PathKind, port uint32, sources ...string) *wardenv1.FirewallRule {
	return &wardenv1.FirewallRule{Id: "r", Path: path, Protocol: wardenv1.Protocol_PROTOCOL_TCP,
		Ports: []*wardenv1.PortRange{{First: port, Last: port}}, SourceCidrs: sources}
}

var everyone = []string{"0.0.0.0/0", "::/0"}

func spec(rev uint64) *wardenv1.FirewallSpec {
	ip, wg := wardenv1.PathKind_PATH_KIND_IP, wardenv1.PathKind_PATH_KIND_WIREGUARD
	return &wardenv1.FirewallSpec{
		Revision: rev,
		Mode:     wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE,
		Protected: &wardenv1.ProtectedAccess{HubCidrs: []string{outside + "/32"},
			AdminCidrs: []string{admin + "/32"}, SshPort: 22},
		Rules: []*wardenv1.FirewallRule{
			rule(ip, 80, everyone...),
			rule(ip, 8081, everyone...),
			rule(ip, 5432, admin+"/32"),
			rule(wg, 7001, "10.90.0.0/24"),
		},
	}
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	return c
}

func apply(t *testing.T, m *firewall.Manager, s *wardenv1.FirewallSpec) {
	t.Helper()
	if _, err := m.Apply(ctx(t), &wardenv1.ApplyFirewall{Spec: s}); err != nil {
		t.Fatal(err)
	}
}

func applyConfirmed(t *testing.T, m *firewall.Manager, s *wardenv1.FirewallSpec) {
	t.Helper()
	apply(t, m, s)
	if err := m.Confirm(ctx(t), s.Revision); err != nil {
		t.Fatal(err)
	}
}

func eventually(t *testing.T, what string, within time.Duration, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", what)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func loaded(table string) bool {
	_, err := sh("nft", "list", "table", "inet", table)
	return err == nil
}

func writeApply(t *testing.T, s *wardenv1.FirewallSpec) string {
	b, err := proto.Marshal(&wardenv1.ApplyFirewall{Spec: s})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "apply.pb")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func readApply(path string) *wardenv1.ApplyFirewall {
	b, err := os.ReadFile(path)
	check(err)
	m := &wardenv1.ApplyFirewall{}
	check(proto.Unmarshal(b, m))
	return m
}
