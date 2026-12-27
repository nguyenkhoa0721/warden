//go:build lab

// These tests need root on Linux with WireGuard. They work only inside network
// namespaces whose names start with "wmesh<pid>-" and delete them afterwards.
package mesh

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	wardenv1 "warden/gen/warden/v1"
)

const (
	helperEnv = "WMESH_STATE"
	relayPort = 3478
)

type request struct {
	Cmd  string `json:"cmd"`
	Arg  string `json:"arg,omitempty"`
	Data []byte `json:"data,omitempty"`
}

type reply struct {
	Error string  `json:"error,omitempty"`
	Text  string  `json:"text,omitempty"`
	Count int     `json:"count,omitempty"`
	MaxMS float64 `json:"max_ms,omitempty"`
}

type talker struct {
	mu     sync.Mutex
	count  int
	maxGap time.Duration
	last   time.Time
	err    error
}

// TestLabHelper is an agent: the other tests start it inside a namespace.
func TestLabHelper(t *testing.T) {
	dir := os.Getenv(helperEnv)
	if dir == "" {
		t.Skip("not started by a lab test")
	}
	m, err := New(dir, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	go func() { _ = m.Run(ctx) }()
	out := json.NewEncoder(os.NewFile(3, "replies"))
	in := json.NewDecoder(os.Stdin)
	var tk talker
	for {
		var q request
		if in.Decode(&q) != nil {
			return
		}
		var r reply
		var err error
		switch q.Cmd {
		case "key":
			r.Text = m.PublicKey()
		case "apply":
			s := &wardenv1.SyncMesh{}
			if err = protojson.Unmarshal(q.Data, s); err == nil {
				err = m.Apply(ctx, s)
			}
		case "relay":
			s := &wardenv1.SetRelayRole{}
			if err = protojson.Unmarshal(q.Data, s); err == nil {
				err = m.SetRelayRole(ctx, s)
			}
		case "status":
			var parts []string
			for _, p := range m.Status() {
				parts = append(parts, p.ServerId+"="+p.ActivePath)
			}
			r.Text = strings.Join(parts, ",")
		case "remove":
			err = m.RemovePeer(ctx, q.Arg)
		case "testpath":
			var res PathResult
			res, err = m.TestPath(ctx, &wardenv1.TestPath{Address: q.Arg, Port: TestPort, MeasureThroughput: true})
			b, _ := json.Marshal(res)
			r.Text = string(b)
		case "echo":
			var l net.Listener
			if l, err = net.Listen("tcp", q.Arg); err == nil {
				go func() {
					for {
						c, err := l.Accept()
						if err != nil {
							return
						}
						go func() { _, _ = io.Copy(c, c) }()
					}
				}()
			}
		case "talk":
			var c net.Conn
			if c, err = net.DialTimeout("tcp", q.Arg, 10*time.Second); err == nil {
				tk.last = time.Now()
				go tk.run(c)
			}
		case "talked":
			tk.mu.Lock()
			r.Count, r.MaxMS = tk.count, float64(max(tk.maxGap, time.Since(tk.last)).Milliseconds())
			if tk.err != nil {
				r.Text = tk.err.Error()
			}
			if q.Arg == "reset" {
				tk.maxGap = 0
			}
			tk.mu.Unlock()
		}
		if err != nil {
			r.Error = err.Error()
		}
		if out.Encode(r) != nil {
			return
		}
	}
}

// run sends a line every 100 ms over one connection and times the echoes.
func (tk *talker) run(c net.Conn) {
	go func() {
		for range time.Tick(100 * time.Millisecond) {
			if _, err := c.Write([]byte("tick\n")); err != nil {
				return
			}
		}
	}()
	s := bufio.NewScanner(c)
	for s.Scan() {
		tk.mu.Lock()
		now := time.Now()
		tk.maxGap = max(tk.maxGap, now.Sub(tk.last))
		tk.last, tk.count = now, tk.count+1
		tk.mu.Unlock()
	}
	tk.mu.Lock()
	tk.err = fmt.Errorf("connection ended: %v", s.Err())
	tk.mu.Unlock()
}

type lab struct {
	t      *testing.T
	prefix string
	hosts  int
}

type machine struct {
	l      *lab
	name   string
	ns     string
	public string // address others see
	nat    bool
	mesh   string
	key    string
	dir    string
	cmd    *exec.Cmd
	in     *json.Encoder
	out    *json.Decoder
}

func (l *lab) run(args ...string) string {
	l.t.Helper()
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		l.t.Fatalf("%s: %v: %s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func (l *lab) in(ns, command string) string {
	l.t.Helper()
	return l.run(append([]string{"/usr/sbin/ip", "netns", "exec", ns}, strings.Fields(command)...)...)
}

func (l *lab) try(ns, command string) error {
	return exec.Command("/usr/sbin/ip", append([]string{"netns", "exec", ns}, strings.Fields(command)...)...).Run()
}

func (l *lab) netns(name string) string {
	l.t.Helper()
	ns := l.prefix + name
	l.run("/usr/sbin/ip", "netns", "add", ns)
	l.t.Cleanup(func() { _ = exec.Command("/usr/sbin/ip", "netns", "del", ns).Run() })
	l.run("/usr/sbin/ip", "-n", ns, "link", "set", "lo", "up")
	return ns
}

// newLab creates the "internet": a router with one /30 per host.
func newLab(t *testing.T) *lab {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	l := &lab{t: t, prefix: fmt.Sprintf("wmesh%d-", os.Getpid())}
	r := l.netns("net")
	l.in(r, "sysctl -qw net.ipv4.ip_forward=1")
	l.in(r, "nft add table ip lab")
	l.in(r, "nft add chain ip lab forward { type filter hook forward priority 0 ; }")
	return l
}

// link connects ns to the router and returns its address.
func (l *lab) link(ns string) string {
	l.t.Helper()
	i := l.hosts
	l.hosts++
	r, port := l.prefix+"net", "h"+strconv.Itoa(i)
	gw, addr := fmt.Sprintf("203.0.113.%d", 4*i+1), fmt.Sprintf("203.0.113.%d", 4*i+2)
	l.run("/usr/sbin/ip", "link", "add", port, "netns", r, "type", "veth", "peer", "name", "eth0", "netns", ns)
	l.in(r, "ip addr add "+gw+"/30 dev "+port)
	l.in(r, "ip link set "+port+" up")
	l.in(ns, "ip addr add "+addr+"/30 dev eth0")
	l.in(ns, "ip link set eth0 up")
	l.in(ns, "ip route add default via "+gw)
	return addr
}

func (l *lab) machine(name, mesh string, nat bool) *machine {
	l.t.Helper()
	m := &machine{l: l, name: name, ns: l.netns(name), mesh: mesh, nat: nat, dir: l.t.TempDir()}
	if !nat {
		m.public = l.link(m.ns)
	} else {
		router := l.netns(name + "-nat")
		m.public = l.link(router)
		l.run("/usr/sbin/ip", "link", "add", "lan", "netns", router, "type", "veth", "peer", "name", "eth0", "netns", m.ns)
		l.in(router, "ip addr add 192.168.77.1/24 dev lan")
		l.in(router, "ip link set lan up")
		l.in(router, "sysctl -qw net.ipv4.ip_forward=1")
		l.in(router, "nft add table ip nat")
		l.in(router, "nft add chain ip nat post { type nat hook postrouting priority 100 ; }")
		l.in(router, "nft add rule ip nat post oifname eth0 masquerade")
		// Unsolicited packets to the router itself get no ICMP answer.
		l.in(router, "nft add chain ip nat input { type filter hook input priority 0 ; policy drop ; }")
		l.in(m.ns, "ip addr add 192.168.77.2/24 dev eth0")
		l.in(m.ns, "ip link set eth0 up")
		l.in(m.ns, "ip route add default via 192.168.77.1")
	}
	m.start()
	m.key = m.call(request{Cmd: "key"}).Text
	return m
}

func (m *machine) start() {
	t := m.l.t
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/usr/sbin/ip", "netns", "exec", m.ns, os.Args[0], "-test.run=^TestLabHelper$")
	cmd.Env = append(os.Environ(), helperEnv+"="+m.dir)
	cmd.ExtraFiles = []*os.File{w}
	if os.Getenv("WMESH_LOG") != "" {
		cmd.Stderr = os.Stderr
	}
	in, err := cmd.StdinPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	m.cmd, m.in, m.out = cmd, json.NewEncoder(in), json.NewDecoder(r)
	t.Cleanup(func() { m.kill(); _ = r.Close() })
}

func (m *machine) kill() {
	_ = m.cmd.Process.Kill()
	_ = m.cmd.Wait()
}

func (m *machine) call(q request) reply {
	m.l.t.Helper()
	var r reply
	if err := m.in.Encode(q); err != nil {
		m.l.t.Fatalf("%s: %v", m.name, err)
	}
	if err := m.out.Decode(&r); err != nil {
		m.l.t.Fatalf("%s: %s: agent gone: %v", m.name, q.Cmd, err)
	}
	if r.Error != "" {
		m.l.t.Fatalf("%s: %s: %s", m.name, q.Cmd, r.Error)
	}
	return r
}

// apply makes the given machines m's peers.
func (m *machine) apply(relays []*machine, peers ...*machine) {
	m.l.t.Helper()
	s := &wardenv1.SyncMesh{Address: m.mesh + "/16", ListenPort: 51820}
	for _, p := range peers {
		mp := &wardenv1.MeshPeer{ServerId: p.name, PublicKey: p.key, AllowedIp: p.mesh}
		if !p.nat {
			mp.Endpoint = p.public + ":51820"
		}
		for _, r := range relays {
			mp.Relays = append(mp.Relays, &wardenv1.MeshRelay{ServerId: r.name, Endpoint: fmt.Sprintf("%s:%d", r.public, relayPort)})
		}
		s.Peers = append(s.Peers, mp)
	}
	b, err := protojson.Marshal(s)
	if err != nil {
		m.l.t.Fatal(err)
	}
	m.call(request{Cmd: "apply", Data: b})
}

func (m *machine) relay(bits uint64, pairs ...[2]*machine) {
	m.l.t.Helper()
	s := &wardenv1.SetRelayRole{Enabled: true, ListenPort: relayPort, MaxBitsPerSecond: bits}
	for _, p := range pairs {
		s.Pairs = append(s.Pairs, &wardenv1.RelayPair{PublicKeyA: p[0].key, PublicKeyB: p[1].key})
	}
	b, err := protojson.Marshal(s)
	if err != nil {
		m.l.t.Fatal(err)
	}
	m.call(request{Cmd: "relay", Data: b})
}

func (m *machine) ping(addr string, extra string) error {
	return m.l.try(m.ns, "ping -c1 -W1 "+extra+" "+addr)
}

// eventually waits for a condition of real processes, which offer nothing to
// synchronise on.
func (l *lab) eventually(limit time.Duration, what string, ok func() bool) time.Duration {
	l.t.Helper()
	start := time.Now()
	for !ok() {
		if time.Since(start) > limit {
			l.t.Fatalf("%s: not within %v", what, limit)
		}
		time.Sleep(200 * time.Millisecond)
	}
	return time.Since(start)
}

func (l *lab) cut(a, b *machine) {
	l.in(l.prefix+"net", "nft add rule ip lab forward ip saddr "+a.public+" ip daddr "+b.public+" drop")
	l.in(l.prefix+"net", "nft add rule ip lab forward ip saddr "+b.public+" ip daddr "+a.public+" drop")
}

func TestLabDirectAndSpoofing(t *testing.T) {
	l := newLab(t)
	a, b, c := l.machine("a", "10.90.0.1", false), l.machine("b", "10.90.0.2", false), l.machine("c", "10.90.0.3", false)
	a.apply(nil, b)
	b.apply(nil, a, c)
	c.apply(nil, b)
	l.eventually(15*time.Second, "a reaches b", func() bool { return a.ping(b.mesh, "") == nil })
	l.eventually(15*time.Second, "c reaches b", func() bool { return c.ping(b.mesh, "") == nil })
	l.eventually(15*time.Second, "status", func() bool { return a.call(request{Cmd: "status"}).Text == "b=direct" })
	if err := a.ping(b.mesh, "-M do -s 1392"); err != nil {
		t.Errorf("full size packet: %v", err)
	}
	link := l.in(a.ns, "ip link show wg-warden")
	if !strings.Contains(link, "mtu 1420") {
		t.Errorf("mtu: %s", link)
	}
	t.Log(strings.TrimSpace(l.in(a.ns, "ip route")))
	t.Log("testpath: ", a.call(request{Cmd: "testpath", Arg: b.mesh}).Text)

	// c takes a's address.
	l.in(b.ns, "nft add table ip lab")
	l.in(b.ns, "nft add chain ip lab in { type filter hook input priority 0 ; }")
	l.in(b.ns, "nft add rule ip lab in iifname wg-warden ip saddr "+a.mesh+" counter")
	l.in(c.ns, "ip addr add "+a.mesh+"/32 dev wg-warden")
	if err := c.ping(b.mesh, "-I "+a.mesh); err == nil {
		t.Error("c was answered using a's address")
	}
	if got := l.in(b.ns, "nft list table ip lab"); !strings.Contains(got, "counter packets 0 ") {
		t.Errorf("packets with a's address from c got in: %s", got)
	}
	if err := c.ping(b.mesh, "-I "+c.mesh); err != nil {
		t.Errorf("c with its own address: %v", err)
	}

	// The mesh returns without the hub after the interface is lost.
	a.kill()
	l.in(a.ns, "ip link del wg-warden")
	a.start()
	l.eventually(15*time.Second, "restored", func() bool { return a.ping(b.mesh, "") == nil })

	b.call(request{Cmd: "remove", Arg: "a"})
	if a.ping(b.mesh, "") == nil {
		t.Error("removed peer still gets through")
	}
}

func TestLabNATRelayFailover(t *testing.T) {
	l := newLab(t)
	a, b := l.machine("a", "10.90.0.1", true), l.machine("b", "10.90.0.2", true)
	r1, r2 := l.machine("r1", "10.90.0.11", false), l.machine("r2", "10.90.0.12", false)
	pair := [2]*machine{a, b}
	r1.relay(0, pair)
	r2.relay(0, pair)
	a.apply([]*machine{r1, r2}, b)
	b.apply([]*machine{r1, r2}, a)
	up := l.eventually(30*time.Second, "through a relay", func() bool { return a.ping(b.mesh, "") == nil })
	t.Logf("connected through the relay in %v", up)
	b.call(request{Cmd: "echo", Arg: b.mesh + ":7000"})
	a.call(request{Cmd: "talk", Arg: b.mesh + ":7000"})
	time.Sleep(15 * time.Second) // let both sides settle and probe
	before := a.call(request{Cmd: "talked", Arg: "reset"})

	active, standby := r1, r2
	if strings.Contains(a.call(request{Cmd: "status"}).Text, "="+r2.name) {
		active, standby = r2, r1
	}
	active.kill()
	killed := time.Now()
	l.eventually(40*time.Second, "traffic over the other relay", func() bool {
		s := a.call(request{Cmd: "talked"})
		return strings.Contains(a.call(request{Cmd: "status"}).Text, "="+standby.name) && s.Count > before.Count+50 && time.Since(killed) > 3*time.Second && a.ping(b.mesh, "") == nil
	})
	time.Sleep(2 * time.Second)
	after := a.call(request{Cmd: "talked"})
	t.Logf("relay killed: longest gap on the TCP connection %.1f s", after.MaxMS/1000)
	if after.Text != "" {
		t.Errorf("tcp: %s", after.Text)
	}
	if after.MaxMS > 20_000 {
		t.Errorf("gap %.1f s is over 20 s", after.MaxMS/1000)
	}
}

func TestLabDirectCutUsesRelayAndRefusesStrangers(t *testing.T) {
	l := newLab(t)
	a, b := l.machine("a", "10.90.0.1", false), l.machine("b", "10.90.0.2", false)
	c, r := l.machine("c", "10.90.0.3", false), l.machine("r", "10.90.0.11", false)
	r.relay(0, [2]*machine{a, b}) // c is not approved
	a.apply([]*machine{r}, b)
	b.apply([]*machine{r}, a, c)
	c.apply([]*machine{r}, b)
	l.cut(c, b)
	l.eventually(15*time.Second, "direct", func() bool { return a.ping(b.mesh, "") == nil })
	b.call(request{Cmd: "echo", Arg: b.mesh + ":7000"})
	a.call(request{Cmd: "talk", Arg: b.mesh + ":7000"})
	time.Sleep(12 * time.Second)
	a.call(request{Cmd: "talked", Arg: "reset"})
	l.cut(a, b)
	l.eventually(30*time.Second, "relayed", func() bool {
		return strings.Contains(a.call(request{Cmd: "status"}).Text, "="+r.name) && a.ping(b.mesh, "") == nil
	})
	time.Sleep(3 * time.Second)
	s := a.call(request{Cmd: "talked"})
	t.Logf("direct path cut: longest gap on the TCP connection %.1f s", s.MaxMS/1000)
	if s.Text != "" || s.MaxMS > 20_000 {
		t.Errorf("tcp: %.1f s %s", s.MaxMS/1000, s.Text)
	}
	// By now c has been trying the relay for more than 20 s.
	if c.ping(b.mesh, "") == nil {
		t.Error("the relay carried an unapproved key")
	}
}

func TestLabSmallPathMTU(t *testing.T) {
	l := newLab(t)
	a, b := l.machine("a", "10.90.0.1", false), l.machine("b", "10.90.0.2", false)
	l.in(l.prefix+"net", "ip link set h0 mtu 1400")
	l.in(l.prefix+"net", "ip link set h1 mtu 1400")
	a.apply(nil, b)
	b.apply(nil, a)
	took := l.eventually(60*time.Second, "mtu lowered", func() bool {
		return strings.Contains(l.in(a.ns, "ip link show wg-warden"), "mtu 1340")
	})
	t.Logf("mtu lowered to 1340 after %v", took)
}

// cpuSeconds is the user and system time of a process, without the kernel's
// receive processing on its behalf.
func cpuSeconds(t *testing.T, pid int) float64 {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(b)[strings.LastIndexByte(string(b), ')')+2:])
	u, _ := strconv.Atoi(f[11])
	s, _ := strconv.Atoi(f[12])
	return float64(u+s) / 100
}

func TestLabThroughput(t *testing.T) {
	l := newLab(t)
	a, b := l.machine("a", "10.90.0.1", false), l.machine("b", "10.90.0.2", false)
	r := l.machine("r", "10.90.0.11", false)
	r.relay(100_000_000_000, [2]*machine{a, b})
	a.apply([]*machine{r}, b)
	b.apply([]*machine{r}, a)
	l.eventually(15*time.Second, "direct", func() bool { return a.ping(b.mesh, "") == nil })
	server := exec.Command("/usr/sbin/ip", "netns", "exec", b.ns, "iperf3", "-s", "-B", b.mesh)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Process.Kill(); _ = server.Wait() })
	time.Sleep(time.Second)
	measure := func(label string, args string) {
		start, cpu := time.Now(), cpuSeconds(t, r.cmd.Process.Pid)
		out := l.in(a.ns, "iperf3 -J -t 8 -c "+b.mesh+" "+args)
		var res struct {
			End struct {
				Sum struct {
					Bits float64 `json:"bits_per_second"`
					Lost float64 `json:"lost_percent"`
				} `json:"sum"`
				Received struct {
					Bits float64 `json:"bits_per_second"`
				} `json:"sum_received"`
			} `json:"end"`
		}
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatal(err)
		}
		used := (cpuSeconds(t, r.cmd.Process.Pid) - cpu) / time.Since(start).Seconds()
		bits := res.End.Received.Bits
		if bits == 0 {
			bits = res.End.Sum.Bits
		}
		t.Logf("%s: %.0f Mbit/s, udp loss %.1f%%, relay process %.0f%% of a core", label, bits/1e6, res.End.Sum.Lost, used*100)
	}
	idleFrom := cpuSeconds(t, a.cmd.Process.Pid)
	time.Sleep(30 * time.Second)
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", a.cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	_, rss, _ := strings.Cut(string(status), "VmRSS:")
	rss, _, _ = strings.Cut(rss, "\n")
	t.Logf("idle agent, one peer and one relay: %.2f%% of a core, RSS %s (the whole test binary)",
		(cpuSeconds(t, a.cmd.Process.Pid)-idleFrom)/30*100, strings.TrimSpace(rss))
	measure("direct tcp", "")
	measure("direct udp 1G", "-u -b 1G -l 1300")
	l.cut(a, b)
	l.eventually(30*time.Second, "relayed", func() bool {
		return strings.Contains(a.call(request{Cmd: "status"}).Text, "="+r.name) && a.ping(b.mesh, "") == nil
	})
	time.Sleep(3 * time.Second)
	measure("relayed tcp", "")
	measure("relayed udp 200M", "-u -b 200M -l 1300")
	measure("relayed udp 1G", "-u -b 1G -l 1300")
}
