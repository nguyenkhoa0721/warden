package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"connectrpc.com/connect"
	"golang.org/x/time/rate"
	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
	"warden/gen/warden/v1/wardenv1connect"
	"warden/internal/hub/ha"
	"warden/internal/hub/store"
	"warden/internal/pki"
)

const (
	maxMessageBytes = 1 << 20
	idleTimeout     = 3 * time.Minute
	helloTimeout    = 10 * time.Second
)

// serverLimits outlive a connection, so reconnecting does not refill them. The
// bursts allow for an agent draining its spool after an outage.
type serverLimits struct {
	connects, messages, events, metrics, reports *rate.Limiter
}

type session struct {
	wakeCh  chan struct{}
	queries chan string
	cancel  context.CancelFunc
	rc      *http.ResponseController
}

func (s *session) wake() {
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

// kick ends a connection, unblocking whatever it is reading or writing.
func (s *session) kick() {
	s.cancel()
	_ = s.rc.SetReadDeadline(time.Unix(1, 0))
	_ = s.rc.SetWriteDeadline(time.Unix(1, 0))
}

type peerInfo struct {
	state  *tls.ConnectionState
	rc     *http.ResponseController
	remote netip.Addr
}

type peerKey struct{}

// AgentHandler serves AgentService. It must only be mounted on a listener
// using pki.AgentPortConfig, with HTTP/2.
func (g *Gateway) AgentHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle(wardenv1connect.NewAgentServiceHandler(agentService{g}, connect.WithReadMaxBytes(maxMessageBytes)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := peerInfo{state: r.TLS, rc: http.NewResponseController(w)}
		if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
			p.remote = ap.Addr().Unmap()
		}
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), peerKey{}, p)))
	})
}

type agentService struct{ g *Gateway }

type revocations struct{ g *Gateway }

// IsRevoked implements pki.Revocations. A certificate the hub has no record of,
// because its server was deleted, counts as revoked.
func (r revocations) IsRevoked(ctx context.Context, serverID string, serial *big.Int) (bool, error) {
	c, err := r.g.store.Certificate(ctx, serial.Text(16))
	if errors.Is(err, store.ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return true, err
	}
	return c.ServerID != serverID || !c.RevokedAt.IsZero(), nil
}

// Revocations is what the agent listener's TLS configuration should consult.
func (g *Gateway) Revocations() pki.Revocations { return revocations{g} }

func (s agentService) identify(ctx context.Context) (string, peerInfo, error) {
	p, ok := ctx.Value(peerKey{}).(peerInfo)
	if !ok {
		return "", p, connect.NewError(connect.CodeUnauthenticated, errors.New("no client certificate"))
	}
	id, err := pki.PeerServerID(ctx, p.state, revocations{s.g})
	if err != nil {
		return "", p, connect.NewError(connect.CodeUnauthenticated, errors.New("certificate refused"))
	}
	return id, p, nil
}

func (g *Gateway) limitsFor(serverID string) *serverLimits {
	g.mu.Lock()
	defer g.mu.Unlock()
	l := g.limits[serverID]
	if l == nil {
		l = &serverLimits{
			connects: rate.NewLimiter(rate.Every(2*time.Second), 20),
			messages: rate.NewLimiter(100, 1000),
			events:   rate.NewLimiter(100, 2000),
			metrics:  rate.NewLimiter(5, 5000),
			reports:  rate.NewLimiter(1, 30),
		}
		g.limits[serverID] = l
	}
	return l
}

func (g *Gateway) wake(serverID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if s := g.sessions[serverID]; s != nil {
		s.wake()
	}
}

// Connected lists the servers with a live stream.
func (g *Gateway) Connected() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, 0, len(g.sessions))
	for id := range g.sessions {
		out = append(out, id)
	}
	return out
}

// Disconnect drops a server's stream and tunnels, for example after revocation.
func (g *Gateway) Disconnect(serverID string) {
	g.mu.Lock()
	s := g.sessions[serverID]
	delete(g.sessions, serverID)
	g.mu.Unlock()
	if s != nil {
		s.kick()
	}
	g.CloseTunnels(serverID)
}

type agentStream = connect.BidiStream[wardenv1.AgentMessage, wardenv1.HubMessage]

// Connect implements the agent's long-lived stream. A new one replaces the old.
func (s agentService) Connect(ctx context.Context, stream *agentStream) error {
	g := s.g
	serverID, peer, err := s.identify(ctx)
	if err != nil {
		return err
	}
	if _, err := g.store.Server(ctx, serverID); err != nil {
		return connect.NewError(connect.CodeUnauthenticated, errors.New("unknown server"))
	}
	limits := g.limitsFor(serverID)
	if !limits.connects.Allow() {
		return connect.NewError(connect.CodeResourceExhausted, errors.New("reconnecting too fast"))
	}
	_ = peer.rc.SetReadDeadline(time.Now().Add(helloTimeout))
	first, err := stream.Receive()
	if err != nil {
		return err
	}
	hello := first.GetHello()
	if hello == nil {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("the first message must be hello"))
	}

	ctx, cancel := context.WithCancel(ctx)
	sess := &session{wakeCh: make(chan struct{}, 1), queries: make(chan string, 1), cancel: cancel, rc: peer.rc}
	g.mu.Lock()
	old := g.sessions[serverID]
	g.sessions[serverID] = sess
	g.mu.Unlock()
	if old != nil {
		old.kick()
	}
	var sender sync.WaitGroup
	defer func() {
		cancel()
		_ = peer.rc.SetWriteDeadline(time.Now().Add(time.Second))
		sender.Wait()
		g.mu.Lock()
		if g.sessions[serverID] == sess {
			delete(g.sessions, serverID)
		}
		g.mu.Unlock()
	}()

	term, standby, err := g.Leadership(ctx)
	if err != nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("hub is not ready"))
	}
	// A standby reads its copy and writes nothing about the agents that call.
	if !g.store.ReadOnly() {
		g.hello(ctx, serverID, peer.remote, hello)
	}
	if err := stream.Send(&wardenv1.HubMessage{Body: &wardenv1.HubMessage_Welcome{Welcome: &wardenv1.Welcome{
		HubTime: timestamppb.New(g.now()), Term: term, Standby: standby,
	}}}); err != nil {
		return err
	}
	acks := make(chan []string, 4)
	sender.Add(1)
	go func() {
		defer sender.Done()
		if err := g.send(ctx, serverID, sess, stream, acks); err != nil && ctx.Err() == nil {
			g.log.Warn("agent stream send", "server_id", serverID, "error", err)
			sess.kick()
		}
	}()
	if !standby {
		g.syncBans(ctx, serverID)
	}
	sess.wake()

	for {
		if ctx.Err() != nil {
			return nil
		}
		_ = peer.rc.SetReadDeadline(time.Now().Add(idleTimeout))
		// A kick may have landed between the check and the new deadline.
		if ctx.Err() != nil {
			return nil
		}
		msg, err := stream.Receive()
		if err != nil {
			return nil
		}
		if limits.messages.Wait(ctx) != nil {
			return nil
		}
		if g.store.ReadOnly() {
			switch b := msg.GetBody().(type) {
			case *wardenv1.AgentMessage_Heartbeat:
				if _, _, err := s.identify(context.WithValue(ctx, peerKey{}, peer)); err != nil {
					return err
				}
			case *wardenv1.AgentMessage_PeerHubStatus:
				g.peerStatus(serverID, b.PeerHubStatus)
			}
			continue
		}
		switch b := msg.GetBody().(type) {
		case *wardenv1.AgentMessage_Heartbeat:
			// A connection lives for days, so revocation is checked again.
			if _, _, err := s.identify(context.WithValue(ctx, peerKey{}, peer)); err != nil {
				return err
			}
			g.heartbeat(ctx, serverID, b.Heartbeat)
		case *wardenv1.AgentMessage_Metrics:
			g.metrics(ctx, serverID, limits, b.Metrics)
		case *wardenv1.AgentMessage_Events:
			ids, err := g.events(ctx, serverID, limits, b.Events)
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				// Not acknowledged, so the agent sends them again.
				g.writeError("store events", "server_id", serverID, "error", err)
				continue
			}
			select {
			case acks <- ids:
			case <-ctx.Done():
				return nil
			}
		case *wardenv1.AgentMessage_CommandResult:
			g.complete(ctx, serverID, b.CommandResult)
		case *wardenv1.AgentMessage_State:
			if limits.reports.Allow() {
				g.state(ctx, serverID, b.State)
			}
		case *wardenv1.AgentMessage_Traffic:
			if limits.reports.Allow() {
				g.traffic(ctx, serverID, b.Traffic)
			}
		case *wardenv1.AgentMessage_Bans:
			if limits.reports.Allow() {
				g.banReport(ctx, serverID, b.Bans)
			}
		case *wardenv1.AgentMessage_PeerHubStatus:
			g.peerStatus(serverID, b.PeerHubStatus)
		}
	}
}

// send owns the sending side of one stream. Commands stay queued until the
// agent answers, so a reconnect sends every unanswered one again, in order.
func (g *Gateway) send(ctx context.Context, serverID string, sess *session, stream *agentStream, acks <-chan []string) error {
	sent := map[string]bool{}
	retry := time.NewTicker(5 * time.Second)
	defer retry.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case ids := <-acks:
			if err := stream.Send(&wardenv1.HubMessage{Body: &wardenv1.HubMessage_EventAck{
				EventAck: &wardenv1.EventAck{EventIds: ids}}}); err != nil {
				return err
			}
			continue
		case id := <-sess.queries:
			if err := stream.Send(&wardenv1.HubMessage{Body: &wardenv1.HubMessage_PeerHubQuery{
				PeerHubQuery: &wardenv1.PeerHubQuery{QueryId: id}}}); err != nil {
				return err
			}
			continue
		case <-sess.wakeCh:
		case <-retry.C:
		}
		_, standby, err := g.Leadership(ctx)
		if err != nil || standby {
			continue
		}
		queued, err := g.store.QueuedCommands(ctx, serverID)
		if err != nil {
			g.log.Error("read command queue", "server_id", serverID, "error", err)
			continue
		}
		for _, c := range deliveryOrder(queued, g.cfg.HubKey.KeyID()) {
			if sent[c.ID] {
				continue
			}
			if err := stream.Send(&wardenv1.HubMessage{Body: &wardenv1.HubMessage_Command{Command: &wardenv1.SignedCommand{
				Payload: c.Payload, KeyId: c.KeyID, Signature: c.Signature}}}); err != nil {
				return err
			}
			sent[c.ID] = true
		}
	}
}

// RenewCertificate issues a new certificate for the caller's own identity.
func (s agentService) RenewCertificate(ctx context.Context, req *connect.Request[wardenv1.RenewCertificateRequest]) (*connect.Response[wardenv1.RenewCertificateResponse], error) {
	serverID, peer, err := s.identify(ctx)
	if err != nil {
		return nil, err
	}
	if !s.g.limitsFor(serverID).reports.Allow() {
		return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("too many requests"))
	}
	der, err := s.g.cfg.CA.Renew(ctx, peer.state.PeerCertificates[0], req.Msg.GetCsrDer(), revocations{s.g})
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("certificate request refused"))
	}
	if err := s.g.recordCertificate(ctx, serverID, der); err != nil {
		s.g.writeError("record certificate", "server_id", serverID, "error", err)
		return nil, connect.NewError(connect.CodeInternal, errors.New("cannot record certificate"))
	}
	// No CA list: the agent keeps the one it pinned at enrollment, which a hub
	// must not be able to change on its own.
	return connect.NewResponse(&wardenv1.RenewCertificateResponse{CertificateDer: der}), nil
}

type peerStatus struct {
	queryID   string
	connected bool
}

// QueryPrimary asks every connected agent whether it still sees the primary.
func (g *Gateway) QueryPrimary(queryID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, s := range g.sessions {
		select {
		case s.queries <- queryID:
		default:
		}
	}
}

func (g *Gateway) peerStatus(serverID string, p *wardenv1.PeerHubStatus) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.peers[serverID] = peerStatus{p.GetQueryId(), p.GetPrimaryConnected()}
	select {
	case g.answered <- struct{}{}:
	default:
	}
}

// pollTimeout is how long agents have to answer a peer query.
const pollTimeout = 3 * time.Second

var _ ha.AgentPoller = (*Gateway)(nil)

// PollPrimary implements ha.AgentPoller: it asks the connected agents whether
// they still see the primary.
func (g *Gateway) PollPrimary(ctx context.Context) (int, []ha.Observation, error) {
	servers, err := g.store.Servers(ctx)
	if err != nil {
		return 0, nil, fmt.Errorf("list servers: %w", err)
	}
	enrolled := 0
	for _, s := range servers {
		if s.Status != store.ServerPending {
			enrolled++
		}
	}
	id := store.NewID()
	asked := len(g.Connected())
	g.QueryPrimary(id)
	timeout := time.NewTimer(pollTimeout)
	defer timeout.Stop()
	for {
		if answered, _ := g.PrimaryVisibility(id); answered >= asked {
			break
		}
		select {
		case <-g.answered:
			continue
		case <-timeout.C:
		case <-ctx.Done():
			return 0, nil, ctx.Err()
		}
		break
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []ha.Observation
	for serverID, p := range g.peers {
		if p.queryID == id {
			out = append(out, ha.Observation{ServerID: serverID, SeesPrimary: p.connected})
		}
	}
	return enrolled, out, nil
}

// PrimaryVisibility counts the answers to a query.
func (g *Gateway) PrimaryVisibility(queryID string) (answered, seeing int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, p := range g.peers {
		if p.queryID == queryID {
			answered++
			if p.connected {
				seeing++
			}
		}
	}
	return answered, seeing
}
