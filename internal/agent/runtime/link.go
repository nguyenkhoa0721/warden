package runtime

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
	"warden/gen/warden/v1/wardenv1connect"
	"warden/internal/agent/watch"
	"warden/internal/core"
	"warden/internal/pki"
)

const (
	maxMessage    = 8 << 20
	batchEvents   = 100
	batchBytes    = 1 << 20
	batchSamples  = 20
	windowEvents  = 200
	maxDirect     = 32
	welcomeWait   = 20 * time.Second
	clockSkew     = 30 * time.Second
	stableSession = time.Minute
)

func pkiNeedsRenewal(leaf *x509.Certificate, now time.Time) bool { return pki.NeedsRenewal(leaf, now) }

// link is the connection to one hub, kept up for as long as the agent runs.
type link struct {
	a         *Agent
	url       string
	wakeCh    chan struct{}
	redialCh  chan struct{}
	direct    chan *wardenv1.AgentMessage // for this hub only; dropped when full
	mu        sync.Mutex
	up        bool
	lastSeen  time.Time
	connected int // welcomes received, for tests and logs
	// leading counts the assume_leadership commands of this hub that wait or run.
	leading atomic.Int32
}

func newLink(a *Agent, url string) *link {
	return &link{a: a, url: url,
		wakeCh: make(chan struct{}, 1), redialCh: make(chan struct{}, 1),
		direct: make(chan *wardenv1.AgentMessage, maxDirect)}
}

func (l *link) poke() {
	select {
	case l.wakeCh <- struct{}{}:
	default:
	}
}

func (l *link) redial() {
	select {
	case l.redialCh <- struct{}{}:
	default:
	}
}

func (l *link) send(m *wardenv1.AgentMessage) {
	select {
	case l.direct <- m:
		l.poke()
	default:
		l.a.log.Warn("reply dropped")
	}
}

func (l *link) state() (bool, time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.up, l.lastSeen
}

func (l *link) setUp(up bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if up {
		l.connected++
	}
	if up || l.up {
		l.lastSeen = l.a.now()
	}
	l.up = up
}

// transport is a fresh HTTP/2 transport to this hub. It dials the saved
// addresses first, so that it works when DNS does not, as during isolation.
func (l *link) transport() (*http.Transport, error) {
	u, err := url.Parse(l.url)
	if err != nil {
		return nil, err
	}
	// Looked up each time: an approved command may have changed this hub.
	endpoint, cas, err := l.a.id.hub(l.url)
	if err != nil {
		return nil, err
	}
	cert, _, _ := l.a.id.credentials()
	conf, err := pki.AgentClientConfig(cert, cas, u.Hostname(), l.a.now)
	if err != nil {
		return nil, err
	}
	return hubTransport(newHubDialer(conf, endpoint, l.a.dialMemory(l.url))), nil
}

func hubTransport(d *hubDialer) *http.Transport {
	return &http.Transport{
		DialTLSContext:        d.connect,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          1,
		IdleConnTimeout:       time.Minute,
		ResponseHeaderTimeout: 30 * time.Second,
		// Pings find a hub that has silently gone.
		HTTP2: &http.HTTP2Config{SendPingTimeout: 20 * time.Second, PingTimeout: 10 * time.Second, WriteByteTimeout: 30 * time.Second},
	}
}

// run reconnects with a jittered, bounded, exponential delay.
func (l *link) run(ctx context.Context) {
	name := "hub " + l.url
	delay := l.a.t.BackoffMin
	for ctx.Err() == nil {
		l.a.pulse.beat(name, 2*time.Minute)
		start := time.Now()
		err := l.session(ctx)
		l.setUp(false)
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, errRedial) {
			delay = l.a.t.BackoffMin
			continue
		}
		if time.Since(start) > stableSession {
			delay = l.a.t.BackoffMin
		}
		l.a.log.Debug("hub connection ended", "hub", l.url, "error", err)
		wait := delay/2 + rand.N(delay/2+1)
		delay = min(delay*2, l.a.t.BackoffMax)
		for wait > 0 {
			step := min(wait, 30*time.Second)
			l.a.pulse.beat(name, step+time.Minute)
			select {
			case <-ctx.Done():
				return
			case <-l.redialCh:
				step, wait = 0, 0
			case <-time.After(step):
			}
			wait -= step
		}
	}
}

var errRedial = errors.New("reconnect requested")

// session holds what is only true for one connection.
type session struct {
	l        *link
	dialed   time.Time
	cancel   context.CancelFunc
	stream   *connect.BidiStreamForClient[wardenv1.AgentMessage, wardenv1.HubMessage]
	inflight map[string]time.Time // events sent and not yet acknowledged
	results  map[string]time.Time // results sent, waiting to settle
	banSeq   uint64
	warned   bool // the standby was told what the leader missed
	stateGen uint64
	stateAt  time.Time
	beatAt   time.Time
}

// send gives up on a hub that stops reading.
func (s *session) send(m *wardenv1.AgentMessage) error {
	stuck := time.AfterFunc(s.l.a.t.SendTimeout, s.cancel)
	defer stuck.Stop()
	if err := s.stream.Send(m); err != nil {
		return fmt.Errorf("send to hub: %w", err)
	}
	return nil
}

func (l *link) session(ctx context.Context) error {
	a := l.a
	select { // a request made before this connection is served by it
	case <-l.redialCh:
	default:
	}
	transport, err := l.transport()
	if err != nil {
		return err
	}
	defer transport.CloseIdleConnections()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	client := wardenv1connect.NewAgentServiceClient(&http.Client{Transport: transport}, l.url,
		connect.WithReadMaxBytes(maxMessage), connect.WithSendMaxBytes(maxMessage))
	s := &session{l: l, dialed: a.now(), cancel: cancel, stream: client.Connect(ctx),
		inflight: map[string]time.Time{}, results: map[string]time.Time{}}
	defer func() { _ = s.stream.CloseResponse() }()
	// Cancelling does not reach a request body that is waiting for its next
	// message, so Receive would block until the hub hung up.
	context.AfterFunc(ctx, func() { _ = s.stream.CloseRequest() })

	hello := a.hello(ctx)
	// A failed send reports only that the stream is broken; Receive says why.
	sendErr := s.send(hello)

	in := make(chan *wardenv1.HubMessage, 8)
	readErr := make(chan error, 1)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel() // before Wait, so that the reader ends
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			m, err := s.stream.Receive()
			if err != nil {
				readErr <- err
				return
			}
			select {
			case in <- m:
			case <-ctx.Done():
				readErr <- ctx.Err()
				return
			}
		}
	}()
	if sendErr != nil {
		return errors.Join(sendErr, <-readErr)
	}

	welcome := time.NewTimer(welcomeWait)
	defer welcome.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-readErr:
		return err
	case <-welcome.C:
		return errors.New("no welcome from the hub")
	case m := <-in:
		w := m.GetWelcome()
		if w == nil {
			return errors.New("the hub did not start with a welcome")
		}
		l.setUp(true)
		a.log.Info("connected to hub", "hub", l.url, "standby", l.url != a.leaderURL())
		if skew := a.now().Sub(w.GetHubTime().AsTime()).Abs(); w.GetHubTime() != nil && skew > clockSkew {
			a.Emit(watch.High(core.EventClockSkew, "clock", map[string]string{"skew": skew.Round(time.Second).String()}))
		}
		if l.url == a.leaderURL() {
			a.connected(ctx)
		}
	}

	tick := time.NewTicker(a.t.Flush)
	defer tick.Stop()
	for {
		a.pulse.beat("hub "+l.url, 2*time.Minute+a.t.SendTimeout)
		if err := s.flush(ctx); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-readErr:
			return err
		case <-l.redialCh:
			return errRedial
		case m := <-in:
			if err := s.handle(m); err != nil {
				return err
			}
		case <-l.wakeCh:
		case <-tick.C:
		}
	}
}

func (a *Agent) hello(ctx context.Context) *wardenv1.AgentMessage {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	h := &wardenv1.Hello{AgentVersion: a.cfg.Version, Term: a.verifier.Term(), SafeMode: a.safe}
	if a.deps.Host != nil {
		info, err := a.deps.Host(ctx)
		if err != nil {
			a.log.Warn("describe host", "error", err)
		}
		h.Host = info
	}
	if a.deps.Firewall != nil {
		if st, err := a.deps.Firewall.Status(ctx); err == nil {
			h.FirewallRevision = st.Firewall.GetRevision()
		}
	}
	return &wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_Hello{Hello: h}}
}

func (s *session) handle(m *wardenv1.HubMessage) error {
	a, l := s.l.a, s.l
	l.setUp(true)
	switch b := m.GetBody().(type) {
	case *wardenv1.HubMessage_Command:
		a.receive(l, s.dialed, b.Command)
	case *wardenv1.HubMessage_EventAck:
		// Only the leader decides what may be forgotten.
		if l.url != a.leaderURL() {
			return nil
		}
		var ids []string
		for _, id := range b.EventAck.GetEventIds() {
			if _, ok := s.inflight[id]; ok {
				delete(s.inflight, id)
				ids = append(ids, id)
			}
		}
		if err := a.spool.Ack(ids); err != nil {
			a.log.Error("forget acknowledged events", "error", err)
		}
	case *wardenv1.HubMessage_PeerHubQuery:
		status := &wardenv1.PeerHubStatus{QueryId: watch.Clean(b.PeerHubQuery.GetQueryId(), 128)}
		for _, other := range a.hubLinks() {
			if other.url == a.leaderURL() {
				up, seen := other.state()
				status.PrimaryConnected = up
				if !seen.IsZero() {
					status.PrimaryLastSeen = timestamppb.New(seen)
				}
			}
		}
		return s.send(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_PeerHubStatus{PeerHubStatus: status}})
	}
	return nil
}

// flush sends whatever is due on this connection.
func (s *session) flush(ctx context.Context) error {
	a := s.l.a
	for {
		select {
		case m := <-s.l.direct:
			if err := s.send(m); err != nil {
				return err
			}
			continue
		default:
		}
		break
	}
	now := a.now()
	if now.Sub(s.beatAt) >= a.t.Heartbeat {
		s.beatAt = now
		if err := s.send(a.heartbeat()); err != nil {
			return err
		}
	}
	if gen := a.stateGen.Load(); gen != s.stateGen || now.Sub(s.stateAt) >= a.t.State {
		s.stateGen, s.stateAt = gen, now
		if err := s.send(a.stateReport(ctx)); err != nil {
			return err
		}
	}
	if s.l.url != a.leaderURL() {
		clear(s.inflight)
		return s.tellStandby()
	}
	a.mu.Lock()
	a.leaderSeen = now
	a.mu.Unlock()

	for _, r := range s.sendableResults() {
		if at, ok := s.results[r.name]; ok {
			if now.Sub(at) >= a.t.Settle {
				a.results.delivered(r.name)
				delete(s.results, r.name)
			}
			continue
		}
		if err := s.send(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_CommandResult{CommandResult: r.msg}}); err != nil {
			return err
		}
		s.results[r.name] = now
	}
	if bans, next := a.bans.since(s.banSeq); len(bans) > 0 {
		if err := s.send(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_Bans{Bans: &wardenv1.BanReport{Bans: bans}}}); err != nil {
			return err
		}
		s.banSeq = next
	}
	for _, at := range s.inflight {
		if now.Sub(at) > a.t.AckTimeout {
			return errors.New("the hub does not acknowledge events")
		}
	}
	return s.drain()
}

// sendableResults is empty on a connection made before the last firewall
// change: the hub must answer it on one opened under the new rules.
func (s *session) sendableResults() []storedResult {
	a := s.l.a
	a.mu.Lock()
	applied := a.applyDone
	a.mu.Unlock()
	if !applied.IsZero() && !s.dialed.After(applied) {
		return nil
	}
	return a.results.pending()
}

// drain sends from the spool, a bounded amount at a time.
func (s *session) drain() error {
	a := s.l.a
	for range 8 {
		records, err := a.spool.Peek(len(s.inflight)+batchEvents, 4<<20)
		if err != nil {
			a.log.Error("read spool", "error", err)
			return nil
		}
		events := &wardenv1.EventBatch{}
		samples := &wardenv1.MetricsBatch{}
		var sampleIDs, traffic, bad []string
		var reports []*wardenv1.TrafficReport
		size := 0
		for _, r := range records {
			var m proto.Message
			switch {
			case strings.HasPrefix(r.ID, metricsPrefix):
				sample := &wardenv1.MetricsSample{}
				if len(samples.Samples) < batchSamples {
					m = sample
				}
			case strings.HasPrefix(r.ID, trafficPrefix):
				if len(reports) < 4 {
					m = &wardenv1.TrafficReport{}
				}
			default:
				_, sent := s.inflight[r.ID]
				if !sent && len(s.inflight)+len(events.Events) < windowEvents && len(events.Events) < batchEvents && size+len(r.Data) <= batchBytes {
					m = &wardenv1.Event{}
				}
			}
			if m == nil {
				continue
			}
			if err := proto.Unmarshal(r.Data, m); err != nil {
				bad = append(bad, r.ID)
				continue
			}
			switch v := m.(type) {
			case *wardenv1.Event:
				events.Events = append(events.Events, v)
				size += len(r.Data)
			case *wardenv1.MetricsSample:
				samples.Samples = append(samples.Samples, v)
				sampleIDs = append(sampleIDs, r.ID)
			case *wardenv1.TrafficReport:
				reports = append(reports, v)
				traffic = append(traffic, r.ID)
			}
		}
		sent := false
		if len(events.Events) > 0 {
			if err := s.send(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_Events{Events: events}}); err != nil {
				return err
			}
			for _, e := range events.Events {
				s.inflight[e.GetId()] = a.now()
			}
			sent = true
		}
		// Metrics and traffic have no acknowledgement in the protocol, so
		// they are forgotten once written to the connection.
		if len(samples.Samples) > 0 {
			if err := s.send(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_Metrics{Metrics: samples}}); err != nil {
				return err
			}
			bad, sent = append(bad, sampleIDs...), true
		}
		for i, r := range reports {
			if err := s.send(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_Traffic{Traffic: r}}); err != nil {
				return err
			}
			bad, sent = append(bad, traffic[i]), true
		}
		if len(bad) > 0 {
			if err := a.spool.Ack(bad); err != nil {
				a.log.Error("forget sent records", "error", err)
				return nil
			}
		}
		if !sent {
			return nil
		}
	}
	s.l.poke()
	return nil
}

// tellStandby sends critical events once the leader has been gone a while, so
// that alerts do not die with it. They stay queued for whoever leads.
func (s *session) tellStandby() error {
	a := s.l.a
	a.mu.Lock()
	lost := a.now().Sub(a.leaderSeen) >= a.t.LeaderLost
	a.mu.Unlock()
	if !lost {
		s.warned = false
		return nil
	}
	if s.warned {
		return nil
	}
	s.warned = true
	records, err := a.spool.Peek(batchEvents, batchBytes)
	if err != nil {
		return nil
	}
	batch := &wardenv1.EventBatch{}
	for _, r := range records {
		e := &wardenv1.Event{}
		if strings.Contains(r.ID, ":") || proto.Unmarshal(r.Data, e) != nil || e.GetSeverity() != wardenv1.Severity_SEVERITY_CRITICAL {
			continue
		}
		batch.Events = append(batch.Events, e)
	}
	if len(batch.Events) == 0 {
		s.warned = false
		return nil
	}
	return s.send(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_Events{Events: batch}})
}

func (a *Agent) heartbeat() *wardenv1.AgentMessage {
	return &wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_Heartbeat{Heartbeat: &wardenv1.Heartbeat{
		SentAt: timestamppb.New(a.now()), Uptime: durationpb.New(a.now().Sub(a.started)),
		SpoolBytes: uint64(a.spool.Stats().Bytes), Modules: a.moduleStatuses(),
	}}}
}

// stateReport reads back what is in force.
func (a *Agent) stateReport(ctx context.Context) *wardenv1.AgentMessage {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	r := &wardenv1.StateReport{}
	if a.deps.Firewall != nil {
		st, err := a.deps.Firewall.Status(ctx)
		if err != nil {
			a.log.Warn("read firewall state", "error", err)
		}
		r.Firewall, r.FirewallPendingConfirmation, r.Isolated = st.Firewall, st.Pending, st.Isolated
		r.BansEnforced = st.BansEnforced
	}
	if a.deps.Mesh != nil && !a.safe {
		r.MeshPeers = a.deps.Mesh.Status()
	}
	if a.deps.Ports != nil && !a.safe {
		ports, err := a.deps.Ports(ctx)
		if err != nil {
			a.log.Debug("list ports", "error", err)
		}
		r.ListeningPorts = ports
	}
	return &wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_State{State: r}}
}

// renew replaces the certificate over the current leader connection's
// credentials, with a new key.
func (a *Agent) renew(ctx context.Context) error {
	var leader *link
	for _, l := range a.hubLinks() {
		if up, _ := l.state(); up && l.url == a.leaderURL() {
			leader = l
		}
	}
	if leader == nil {
		return errors.New("not connected to the hub")
	}
	transport, err := leader.transport()
	if err != nil {
		return err
	}
	defer transport.CloseIdleConnections()
	key, csr, err := newKey()
	if err != nil {
		return err
	}
	client := wardenv1connect.NewAgentServiceClient(&http.Client{Transport: transport}, leader.url, connect.WithReadMaxBytes(maxIdentity))
	res, err := client.RenewCertificate(ctx, connect.NewRequest(&wardenv1.RenewCertificateRequest{CsrDer: csr}))
	if err != nil {
		return err
	}
	if err := a.id.renewed(key, res.Msg.GetCertificateDer()); err != nil {
		return err
	}
	a.log.Info("certificate renewed")
	for _, l := range a.hubLinks() {
		l.redial()
	}
	return nil
}
