package runtime

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/firewall"
)

func TestWhereSSHDListens(t *testing.T) {
	ap := netip.MustParseAddrPort
	tests := []struct {
		name    string
		sockets []listener
		units   []netip.AddrPort
		config  []uint16
		ports   []uint16
		dial    string
	}{
		{name: "nothing known", sockets: []listener{{addr: ap("0.0.0.0:80"), root: true}}},
		{name: "socket activation, sshd -T fails",
			sockets: []listener{{addr: ap("[::]:22"), root: true}, {addr: ap("0.0.0.0:22"), root: true}, {addr: ap("0.0.0.0:2222"), root: true}, {addr: ap("[::]:2222"), root: true}},
			units:   []netip.AddrPort{ap("[::]:2222"), ap("[::]:22"), ap("0.0.0.0:22"), ap("0.0.0.0:2222")},
			ports:   []uint16{22, 2222}, dial: "127.0.0.1:22"},
		{name: "dual stack unit", sockets: []listener{{addr: ap("[::]:2222"), root: true}}, units: []netip.AddrPort{ap("[::]:2222")},
			ports: []uint16{2222}, dial: "[::1]:2222"},
		{name: "one address only", sockets: []listener{{addr: ap("10.0.0.5:2200"), daemon: true, root: true}},
			ports: []uint16{2200}, dial: "10.0.0.5:2200"},
		{name: "a unit that is not listening", units: []netip.AddrPort{ap("0.0.0.0:22")}},
		{name: "forwarded ports of a session are not sshd's",
			sockets: []listener{{addr: ap("0.0.0.0:22"), daemon: true, root: true}, {addr: ap("127.0.0.1:6010")}},
			ports:   []uint16{22}, dial: "127.0.0.1:22"},
		{name: "a loopback listener needs no opening",
			sockets: []listener{{addr: ap("127.0.0.1:2000"), daemon: true, root: true}, {addr: ap("192.0.2.9:22"), daemon: true, root: true}},
			ports:   []uint16{22}, dial: "127.0.0.1:2000"},
		{name: "configuration", sockets: []listener{{addr: ap("0.0.0.0:2022"), root: true}}, config: []uint16{2022, 9},
			ports: []uint16{2022}, dial: "127.0.0.1:2022"},
		{name: "a user's process on the configured port is not sshd",
			sockets: []listener{{addr: ap("127.0.0.1:2022")}}, config: []uint16{2022}},
		{name: "nor on the port a unit names",
			sockets: []listener{{addr: ap("127.0.0.1:2222")}}, units: []netip.AddrPort{ap("0.0.0.0:2222")}},
		{name: "and it cannot get ahead of the real one",
			sockets: []listener{{addr: ap("10.0.0.5:2022"), daemon: true, root: true}, {addr: ap("127.0.0.1:2022")}},
			config:  []uint16{2022}, ports: []uint16{2022}, dial: "10.0.0.5:2022"},
	}
	for _, tt := range tests {
		s := &sshdPorts{
			sockets: func() ([]listener, error) { return tt.sockets, nil },
			units:   func(context.Context, []string) []netip.AddrPort { return tt.units },
			config:  func(context.Context) []uint16 { return tt.config },
		}
		listen := s.addrs(context.Background(), true)
		if got := sshPorts(listen); !slices.Equal(got, tt.ports) {
			t.Errorf("%s: ports %v", tt.name, got)
		}
		if tt.dial != "" && (len(listen) == 0 || dialAddr(listen[0]).String() != tt.dial) {
			t.Errorf("%s: listen %v", tt.name, listen)
		}
	}
}

func TestParseListen(t *testing.T) {
	got := parseListen([][]any{{"Stream", "0.0.0.0:22"}, {"Stream", "[::]:2222"}, {"Stream", "/run/x.sock"},
		{"Datagram", "0.0.0.0:5"}, {"Stream"}, {1, 2}})
	if len(got) != 2 || got[0].Port() != 22 || got[1].Port() != 2222 {
		t.Fatal(got)
	}
	if parseListen("nonsense") != nil {
		t.Fatal("accepted another type")
	}
}

func TestMovedSSHPortIsReportedOnce(t *testing.T) {
	spec := &wardenv1.FirewallSpec{Mode: wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE,
		Protected: &wardenv1.ProtectedAccess{SshPort: 22},
		Rules: []*wardenv1.FirewallRule{{Protocol: wardenv1.Protocol_PROTOCOL_TCP,
			Ports: []*wardenv1.PortRange{{First: 8000, Last: 8010}}}}}
	ports := []uint16{22}
	var events []*wardenv1.Event
	c := &closedSSH{
		status: func(context.Context) (firewall.Status, error) { return firewall.Status{Firewall: spec}, nil },
		ports:  func(context.Context) []uint16 { return ports },
		emit:   func(e *wardenv1.Event) { events = append(events, e) },
	}
	check := func(want int) {
		t.Helper()
		if err := c.check(context.Background()); err != nil || len(events) != want {
			t.Fatal(len(events), err)
		}
	}
	check(0)
	ports = []uint16{8005}
	check(0)
	ports = []uint16{2222}
	check(1)
	check(1)
	if e := events[0]; e.Severity != wardenv1.Severity_SEVERITY_HIGH || e.Attributes["port"] != "2222" {
		t.Fatal(e)
	}
	spec.Mode = wardenv1.FirewallMode_FIREWALL_MODE_OBSERVE
	check(1)
}

func TestConntrackFillingUp(t *testing.T) {
	var events []*wardenv1.Event
	var count uint64
	observing := true
	c := &conntrackWatch{
		usage: func() (uint64, uint64, bool) { return count, 1000, true },
		giveUp: func(context.Context) (bool, error) {
			was := observing
			observing = false
			return was, nil
		},
		emit: func(e *wardenv1.Event) { events = append(events, e) },
	}
	for _, step := range []struct {
		count  uint64
		events int
	}{{100, 0}, {799, 0}, {800, 1}, {850, 1}, {700, 1}, {820, 1}, {599, 1}, {810, 2}, {900, 3}, {950, 3}} {
		count = step.count
		if err := c.check(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(events) != step.events {
			t.Fatalf("at %d: %d events, want %d", count, len(events), step.events)
		}
	}
	last := events[2]
	if observing || last.Attributes["count"] != "900" || last.Attributes["max"] != "1000" || !strings.Contains(last.Attributes["reason"], "removed") {
		t.Fatalf("observing %v, event %v", observing, last.Attributes)
	}
}

func TestOnlyTheRealSSHDIsTaken(t *testing.T) {
	real := procInfo{name: "sshd", parent: 1, root: true, exe: "/usr/sbin/sshd", exeByRoot: true}
	if !real.isSSHD() {
		t.Fatal("refused sshd")
	}
	upgraded := real
	upgraded.exe += " (deleted)"
	if !upgraded.isSSHD() {
		t.Fatal("refused sshd after a package upgrade")
	}
	for name, edit := range map[string]func(*procInfo){
		"another name":          func(p *procInfo) { p.name = "nc" },
		"a session":             func(p *procInfo) { p.parent = 900 },
		"a user's process":      func(p *procInfo) { p.root = false },
		"a program elsewhere":   func(p *procInfo) { p.exe = "/tmp/sshd" },
		"a look-alike path":     func(p *procInfo) { p.exe = "/home/x/usr/sbin/sshd" },
		"a user's program":      func(p *procInfo) { p.exeByRoot = false },
		"a writable program":    func(p *procInfo) { p.exeMutable = true },
		"an unreadable program": func(p *procInfo) { p.exe = "" },
	} {
		p := real
		edit(&p)
		if p.isSSHD() {
			t.Errorf("took %s for sshd", name)
		}
	}
}
