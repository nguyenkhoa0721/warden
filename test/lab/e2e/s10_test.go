//go:build lab

package e2e

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
	"warden/gen/warden/v1/wardenv1connect"
	"warden/internal/hub/store"
	"warden/internal/pki"
)

const simulated = 15

type simAgent struct {
	name   string
	client wardenv1connect.AgentServiceClient
	term   uint64
}

func hubHTTP(conf *tls.Config) *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: conf, ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return new(net.Dialer).DialContext(ctx, network, net.JoinHostPort(hubIP, port))
		}}}
}

// enrollSim takes an identity exactly as an agent does.
func (f *fleet) enrollSim(t *testing.T, name string) simAgent {
	t.Helper()
	var added struct {
		ServerID string `json:"server_id"`
		Command  string `json:"install_command"`
	}
	f.post(t, "/servers", map[string]any{"name": name, "group_ids": []string{}}, &added)
	words := strings.Fields(added.Command)
	flag := func(n string) string {
		if i := slices.Index(words, n); i >= 0 && i+1 < len(words) {
			return strings.Trim(words[i+1], "'\"")
		}
		t.Fatalf("no %s in %q", n, added.Command)
		return ""
	}
	var fp [32]byte
	b, err := hex.DecodeString(strings.ReplaceAll(strings.TrimPrefix(strings.ToLower(flag("--ca-fingerprint")), "sha256:"), ":", ""))
	if err != nil || len(b) != 32 {
		t.Fatalf("fingerprint: %v", err)
	}
	copy(fp[:], b)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	conf, err := pki.EnrollmentClientConfig(fp, "hub.warden.test", time.Now)
	if err != nil {
		t.Fatal(err)
	}
	client := wardenv1connect.NewEnrollmentServiceClient(hubHTTP(conf), "https://hub.warden.test:8444")
	var res *connect.Response[wardenv1.EnrollResponse]
	waitFor(t, 3*time.Minute, "enroll "+name, func() bool {
		res, err = client.Enroll(context.Background(), connect.NewRequest(&wardenv1.EnrollRequest{Token: flag("--token"), CsrDer: csr,
			Host: &wardenv1.HostInfo{Hostname: name, OsId: "ubuntu", OsVersion: "24.04", Arch: "arm64", CpuCount: 2, MemoryBytes: 2 << 30}}))
		if err != nil {
			t.Logf("enroll %s: %v", name, err)
			time.Sleep(5 * time.Second)
		}
		return err == nil
	})
	var cas []*x509.Certificate
	for _, der := range res.Msg.GetCaChainDer() {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		cas = append(cas, c)
	}
	mtls, err := pki.AgentClientConfig(tls.Certificate{Certificate: [][]byte{res.Msg.GetCertificateDer()}, PrivateKey: key}, cas, "hub.warden.test", time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return simAgent{name: name, term: res.Msg.GetTerm(), client: wardenv1connect.NewAgentServiceClient(hubHTTP(mtls), "https://hub.warden.test:8443")}
}

type simStats struct{ sent, acked, broken atomic.Int64 }

func sample() *wardenv1.MetricsSample {
	s := &wardenv1.MetricsSample{At: timestamppb.Now(), CpuPercent: 12, Load1: 0.4, MemoryUsedBytes: 700 << 20, MemoryTotalBytes: 2 << 30,
		Disks: []*wardenv1.DiskUsage{{Mount: "/", UsedBytes: 10 << 30, TotalBytes: 40 << 30}}}
	for i := range 20 {
		s.TopProcesses = append(s.TopProcesses, &wardenv1.ProcessSample{Pid: uint32(100 + i), Name: "app", User: "root",
			Command: "/usr/bin/app --worker", CpuPercent: 1, MemoryBytes: 30 << 20, StartTimeTicks: 1})
	}
	return s
}

// run behaves as a connected agent until ctx ends. storm, when set, also sends
// events as fast as the hub takes them.
func (a simAgent) run(ctx context.Context, st *simStats, storm <-chan struct{}) {
	for ctx.Err() == nil {
		stream := a.client.Connect(ctx)
		var send sync.Mutex
		put := func(m *wardenv1.AgentMessage) error {
			send.Lock()
			defer send.Unlock()
			return stream.Send(m)
		}
		if put(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_Hello{Hello: &wardenv1.Hello{AgentVersion: "0.0.1", Term: a.term,
			Host: &wardenv1.HostInfo{Hostname: a.name, OsId: "ubuntu", Arch: "arm64", CpuCount: 2, MemoryBytes: 2 << 30}}}}) != nil {
			st.broken.Add(1)
			time.Sleep(time.Second)
			continue
		}
		done := make(chan struct{})
		window := make(chan struct{}, 4) // batches the hub has not acknowledged
		go func() {
			defer close(done)
			for {
				m, err := stream.Receive()
				if err != nil {
					return
				}
				if ack := m.GetEventAck(); ack != nil {
					st.acked.Add(int64(len(ack.GetEventIds())))
					select {
					case <-window:
					default:
					}
				}
			}
		}()
		metrics, beat := time.NewTicker(15*time.Second), time.NewTicker(30*time.Second)
		var stormed <-chan struct{}
		for alive := true; alive; {
			var err error
			if stormed != nil {
				select {
				case window <- struct{}{}:
					batch := &wardenv1.EventBatch{}
					for i := range 200 {
						batch.Events = append(batch.Events, &wardenv1.Event{Id: store.NewID(), At: timestamppb.Now(), Kind: "file.changed",
							Severity: wardenv1.Severity_SEVERITY_INFO, Subject: fmt.Sprintf("/etc/storm/%d", i),
							Attributes: map[string]string{"path": fmt.Sprintf("/etc/storm/%d", i), "sha256": strings.Repeat("a", 64)}})
					}
					if err = put(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_Events{Events: batch}}); err == nil {
						st.sent.Add(200)
					}
				default:
				}
			}
			var wait <-chan time.Time
			if stormed != nil {
				wait = time.After(5 * time.Millisecond)
			}
			select {
			case <-ctx.Done():
				alive = false
			case <-done:
				alive = false
				st.broken.Add(1)
			case <-storm:
				storm, stormed = nil, make(chan struct{})
			case <-metrics.C:
				err = put(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_Metrics{Metrics: &wardenv1.MetricsBatch{Samples: []*wardenv1.MetricsSample{sample()}}}})
			case <-beat.C:
				err = put(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_Heartbeat{Heartbeat: &wardenv1.Heartbeat{SentAt: timestamppb.Now()}}})
			case <-wait:
			}
			if err != nil {
				alive = false
				st.broken.Add(1)
			}
		}
		metrics.Stop()
		beat.Stop()
		_ = stream.CloseRequest()
		<-done
		_ = stream.CloseResponse()
		if ctx.Err() == nil {
			time.Sleep(time.Second)
		}
	}
}

// usage is a process's resident memory in MB and the CPU time it has used.
func usage(t *testing.T, node, process string) (rss float64, cpu float64) {
	t.Helper()
	out := must(t, node, "pid=$(pgrep -xo "+process+"); grep VmRSS /proc/$pid/status | awk '{print $2}'; awk '{print $14+$15}' /proc/$pid/stat; getconf CLK_TCK")
	f := strings.Fields(out)
	kb, _ := strconv.ParseFloat(f[0], 64)
	ticks, _ := strconv.ParseFloat(f[1], 64)
	hz, _ := strconv.ParseFloat(f[2], 64)
	return kb / 1024, ticks / hz
}

// measure watches the hub and one real agent for a while, asking the API as a
// person with the dashboard open would.
func (f *fleet) measure(t *testing.T, what string, d time.Duration) {
	t.Helper()
	_, hub0 := usage(t, "hub", "warden-hub")
	_, agent0 := usage(t, "web", "warden-agent")
	paths := []string{"/overview", "/servers", "/incidents", "/changes?minutes=60", "/servers/" + f.ids["web"] + "/metrics?range=1h", "/servers/" + f.ids["web"]}
	took := map[string][]time.Duration{}
	start := time.Now()
	var hubPeak, agentPeak float64
	for time.Since(start) < d {
		for _, p := range paths {
			at := time.Now()
			if err := f.call("GET", p, nil, nil); err != nil {
				t.Errorf("%s: GET %s: %v", what, p, err)
			}
			took[p] = append(took[p], time.Since(at))
		}
		h, _ := usage(t, "hub", "warden-hub")
		a, _ := usage(t, "web", "warden-agent")
		hubPeak, agentPeak = max(hubPeak, h), max(agentPeak, a)
		time.Sleep(2 * time.Second)
	}
	secs := time.Since(start).Seconds()
	_, hub1 := usage(t, "hub", "warden-hub")
	_, agent1 := usage(t, "web", "warden-agent")
	t.Logf("%s over %.0fs: hub %.1f MB, %.1f%% of a core; agent on web %.1f MB, %.2f%% of a core", what, secs,
		hubPeak, (hub1-hub0)/secs*100, agentPeak, (agent1-agent0)/secs*100)
	for _, p := range paths {
		l := took[p]
		slices.Sort(l)
		t.Logf("    GET %-60s p50 %v p95 %v max %v", p, l[len(l)/2].Round(100*time.Microsecond),
			l[len(l)*95/100].Round(100*time.Microsecond), l[len(l)-1].Round(100*time.Microsecond))
	}
}

func Test10Load(t *testing.T) {
	f := need(t)
	f.enforce(t)
	f.measure(t, "5 real agents, idle", time.Minute)

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	stats := &simStats{}
	storm := make(chan struct{})
	start := time.Now()
	for i := range simulated {
		a := f.enrollSim(t, fmt.Sprintf("sim-%02d", i))
		var mine <-chan struct{}
		if i == 0 {
			mine = storm
		}
		wg.Add(1)
		go func() { defer wg.Done(); a.run(ctx, stats, mine) }()
	}
	t.Logf("%d more agents enrolled and connected in %v", simulated, time.Since(start).Round(time.Second))
	waitFor(t, time.Minute, "20 servers online", func() bool {
		var page struct{ Items []server }
		f.get(t, "/servers", &page)
		online := 0
		for _, s := range page.Items {
			if s.Status == "online" {
				online++
			}
		}
		return online == 5+simulated
	})
	f.measure(t, "20 agents", time.Minute)

	close(storm)
	// A real server has a storm of its own at the same time.
	must(t, "web", "systemd-run --quiet --unit=wle2e-churn sh -c 'n=0; while [ $n -lt 3000 ]; do echo x >/etc/cron.d/wle2e-storm-$n; n=$((n+1)); done; sleep 30; rm -f /etc/cron.d/wle2e-storm-*'")
	f.measure(t, "20 agents and an event storm", time.Minute)
	sent, acked := stats.sent.Load(), stats.acked.Load()
	t.Logf("storm: %d events sent, %d acknowledged (%.0f/s), %d broken streams", sent, acked, float64(acked)/60, stats.broken.Load())
	t.Logf("hub data: %s", must(t, "hub", "du -sh /var/lib/warden* 2>/dev/null; df -h /var/lib | tail -1"))
	out, _ := run("web", "journalctl --no-pager -o cat -u warden-agent --since -2min | grep -v 'process events' | grep -E 'WARN|ERROR' | sort | uniq -c | head")
	t.Logf("agent warnings during the storm:\n%s", out)
}
