// Package gateway is what agents talk to: enrollment, the per-server stream,
// the command queue, the SSH tunnel and the detection pipeline behind them.
//
// An agent is identified only by its verified certificate. Everything else it
// sends is untrusted, bounded and scoped to its own server.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/command"
	"warden/internal/hub/detect"
	"warden/internal/hub/ha"
	"warden/internal/hub/store"
	"warden/internal/pki"
)

// Notification is something a person should hear about, or a fact that should
// be kept outside the hub.
type Notification struct {
	Kind string // "incident", "metric", "bans_paused", "address_changed", "term", "audit_head",
	// "host_key_changed", "wireguard_key_changed", "events_limit", "bans_kept"
	Severity   wardenv1.Severity
	ServerID   string
	IncidentID string
	// Subject tells notifications of one kind and server apart, so that they
	// are not merged as repeats.
	Subject string
	Title   string // Vietnamese; untrusted parts are already quoted
}

// Notifier delivers notifications. Notify must not block for long.
type Notifier interface {
	Notify(ctx context.Context, n Notification)
}

// Leader is the leadership state kept across restarts; *ha.Controller
// implements it.
type Leader interface {
	State() ha.State
	Observe(ctx context.Context, term uint64, holder string) error
}

// Config configures a Gateway.
type Config struct {
	Store *store.Store
	CA    *pki.CA
	// Peer is the other hub of a pair, or nil. A newly enrolled agent pins its
	// CA too.
	Peer *wardenv1.TrustedHub
	// HubID names this hub in leadership terms.
	HubID string
	// HubKey signs automatic commands.
	HubKey *command.Signer
	// Trust is what a newly enrolled agent pins: the hub and signer keys of
	// every hub, and their SSH CAs.
	Trust *wardenv1.TrustBundle
	// Endpoints are the hubs an agent may dial.
	Endpoints []*wardenv1.HubEndpoint
	// HubCIDRs and AdminCIDRs are addresses no rule or ban may cut off.
	HubCIDRs   []netip.Prefix
	AdminCIDRs []netip.Prefix
	// Leader decides the role when set. Otherwise the term in the store does,
	// and Standby says what this hub is before any term has been recorded.
	Leader  Leader
	Standby bool
	// BehindProxy says a proxy opens the agents' connections to this process,
	// so their remote address is not the server's and proves nothing.
	BehindProxy bool
	// MaxEventsPerDay bounds the events stored for one server a day; 20000
	// when zero.
	MaxEventsPerDay int
	// Logins remembers login sources a person vouched for. Nil keeps them in
	// the store's settings.
	Logins   LoginMemory
	Notifier Notifier
	// Changed tells live views what to refetch: "server", "incident", "ban" or
	// "operation".
	Changed func(kind, id string)
	Log     *slog.Logger
	Now     func() time.Time
	// ReplayGrace is how long a "sequence already used" answer waits for the
	// real result before the outcome is recorded as unknown.
	ReplayGrace time.Duration
}

// Gateway serves agents. It is safe for concurrent use.
type Gateway struct {
	cfg     Config
	store   *store.Store
	log     *slog.Logger
	now     func() time.Time
	monitor *detect.Monitor
	engine  *detect.Engine
	corr    *detect.Correlator
	enroll  *enrollLimiter

	queueMu sync.Mutex // orders sequence allocation and enqueueing
	addrMu  sync.Mutex // one address is not given to two servers at once
	hourMu  sync.Mutex

	mu          sync.Mutex
	sessions    map[string]*session
	limits      map[string]*serverLimits
	tunnels     map[tunnelKey]*PendingTunnel
	doubtful    map[string]doubt // by command ID
	peers       map[string]peerStatus
	terms       map[string]termVote
	logged      map[string]time.Time // when each repeating error was last logged
	daily       map[string]*dayCount // guarded by detectMu
	maintenance map[string]time.Time
	result      func(ctx context.Context, operationID, serverID string)

	detectMu  sync.Mutex           // one event batch is judged at a time
	peerBans  map[string]time.Time // bans of a server already reported, under detectMu
	incidents map[string]string
	frozen    map[string][]time.Time

	banMu        sync.Mutex
	banWindow    []time.Time
	banPerServer map[string][]time.Time

	answered chan struct{} // signalled when an agent answers a peer query
}

// New returns a gateway and restores open incidents and metric history.
func New(ctx context.Context, cfg Config) (*Gateway, error) {
	if cfg.Store == nil || cfg.CA == nil || cfg.HubKey == nil || cfg.HubID == "" {
		return nil, errors.New("gateway: store, CA, hub key and hub ID are required")
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.ReplayGrace == 0 {
		cfg.ReplayGrace = 30 * time.Second
	}
	g := &Gateway{
		cfg: cfg, store: cfg.Store, log: cfg.Log, now: cfg.Now,
		monitor: detect.NewMonitor(cfg.Now), engine: detect.NewEngine(cfg.Now), corr: detect.NewCorrelator(),
		sessions: map[string]*session{}, limits: map[string]*serverLimits{}, tunnels: map[tunnelKey]*PendingTunnel{},
		doubtful: map[string]doubt{}, peers: map[string]peerStatus{},
		terms: map[string]termVote{}, logged: map[string]time.Time{}, daily: map[string]*dayCount{}, incidents: map[string]string{}, frozen: map[string][]time.Time{},
		maintenance: map[string]time.Time{}, banPerServer: map[string][]time.Time{}, peerBans: map[string]time.Time{}, enroll: newEnrollLimiter(cfg.Now),
		answered: make(chan struct{}, 1),
	}
	if g.cfg.Logins == nil {
		g.cfg.Logins = &settingLogins{store: cfg.Store}
	}
	if err := g.restore(ctx); err != nil {
		return nil, fmt.Errorf("gateway: restore: %w", err)
	}
	return g, nil
}

// OnResult registers who is told that a command of an operation was answered,
// or, with an empty operation ID, that a server reported its state.
func (g *Gateway) OnResult(f func(ctx context.Context, operationID, serverID string)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.result = f
}

func (g *Gateway) report(ctx context.Context, operationID, serverID string) {
	g.mu.Lock()
	f := g.result
	g.mu.Unlock()
	if f != nil {
		f(ctx, operationID, serverID)
	}
}

func (g *Gateway) notify(ctx context.Context, n Notification) {
	if g.cfg.Notifier != nil {
		g.cfg.Notifier.Notify(ctx, n)
	}
}

func (g *Gateway) changed(kind, id string) {
	if g.cfg.Changed != nil {
		g.cfg.Changed(kind, id)
	}
}

// HubID names this hub.
func (g *Gateway) HubID() string { return g.cfg.HubID }

// HubKeyID identifies the key of automatic commands.
func (g *Gateway) HubKeyID() string { return g.cfg.HubKey.KeyID() }

// Leadership returns the current term and whether this hub must not change
// anything.
func (g *Gateway) Leadership(ctx context.Context) (term uint64, standby bool, err error) {
	if g.cfg.Leader != nil {
		s := g.cfg.Leader.State()
		return s.Term, s.Role != ha.RolePrimary, nil
	}
	term, holder, err := g.store.Term(ctx)
	if err != nil {
		return 0, true, fmt.Errorf("read leadership term: %w", err)
	}
	if term == 0 {
		return 0, g.cfg.Standby, nil
	}
	return term, holder != g.cfg.HubID, nil
}

// Run does the periodic jobs until ctx ends.
func (g *Gateway) Run(ctx context.Context) error {
	fast := time.NewTicker(10 * time.Second)
	minute := time.NewTicker(time.Minute)
	hour := time.NewTicker(time.Hour)
	defer fast.Stop()
	defer minute.Stop()
	defer hour.Stop()
	for {
		var err error
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-fast.C:
			err = g.Tick(ctx)
		case <-minute.C:
			_, err = g.store.Rollup(ctx)
		case <-hour.C:
			_, err1 := g.store.Prune(ctx)
			_, err2 := g.store.PruneMetrics(ctx)
			err = errors.Join(err1, err2, g.PublishAuditHead(ctx))
		}
		if err != nil && ctx.Err() == nil {
			g.log.Error("periodic job", "error", err)
		}
	}
}

// PublishAuditHead sends the newest audit entry's hash out through the
// notifier: the chain alone cannot show that its end was cut off.
func (g *Gateway) PublishAuditHead(ctx context.Context) error {
	seq, hash, err := g.store.AuditHead(ctx)
	if err != nil {
		return fmt.Errorf("read audit head: %w", err)
	}
	if seq > 0 {
		g.notify(ctx, Notification{Kind: "audit_head", Severity: wardenv1.Severity_SEVERITY_INFO,
			Title: fmt.Sprintf("Audit log checkpoint: entry %d, hash %x", seq, hash)})
	}
	return nil
}

// Tick detects silent servers, expires commands and settles doubtful ones.
func (g *Gateway) Tick(ctx context.Context) error {
	for _, a := range g.monitor.CheckOffline() {
		g.metricAlert(ctx, a)
	}
	if _, err := g.store.ExpireCommands(ctx); err != nil {
		return fmt.Errorf("expire commands: %w", err)
	}
	return g.settle(ctx)
}
