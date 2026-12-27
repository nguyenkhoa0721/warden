// Package app builds the hub from its configuration and owns its lifetime:
// what runs, in which role, and in which order it stops.
package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/api"
	"warden/internal/hub/auth"
	"warden/internal/hub/ha"
	"warden/internal/hub/ops"
	"warden/internal/hub/store"
	"warden/internal/pki"
	"warden/internal/signer"
	"warden/internal/signer/client"
)

// Signer is everything the hub asks of warden-signer.
type Signer interface {
	ops.Signer
	api.Signer
}

const (
	startTimeout   = 20 * time.Second
	serverCertLife = 397 * 24 * time.Hour
)

// App is a running hub. A standby builds a new set of services over every newer
// copy of the primary's database and again when it takes over; requests go to
// whichever set is current.
type App struct {
	cfg     Config
	log     *slog.Logger
	id      *identity
	cipher  *store.Cipher
	signer  Signer
	keys    signer.PublicKeys
	ctrl    *ha.Controller
	limits  *api.Limits
	signIns *signIns

	// standby state; nil on a hub that started as primary
	replica     *ha.Standby
	watcher     *ha.Watcher
	sessions    *memorySessions
	counts      *memory
	standbyAuth *auth.Authenticator
	// work that only a standby does, stopped by a takeover
	standbyCtx  context.Context
	standbyStop context.CancelFunc
	views       int
	viewData    time.Time    // how new the data being shown is
	viewAt      time.Time    // when it started being shown
	heldUntil   atomic.Int64 // a takeover is waiting to be confirmed
	standbySeen atomic.Int64 // when the other hub last asked for /healthz
	// approvedData is how new the copy was that a takeover was shown from.
	approvedData atomic.Int64

	heartbeat *ha.Heartbeat

	mu       sync.RWMutex
	current  *node
	promoted *node // built by Promote, not yet serving
	closed   bool

	// background work owned by the App
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// New builds the hub and starts its periodic work. Close stops it.
func New(ctx context.Context, cfg Config) (*App, error) {
	return newApp(ctx, cfg, client.New(cfg.SignerSocket))
}

func newApp(ctx context.Context, cfg Config, sg Signer) (a *App, err error) {
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("configuration: %w", err)
	}
	a = &App{cfg: cfg, log: cfg.Log, signer: sg, limits: api.NewLimits(cfg.Limits), signIns: newSignIns(cfg.Now, logger(cfg.Log, "signins"))}
	a.ctx, a.cancel = context.WithCancel(context.Background())
	defer func() {
		if err != nil {
			a.cancel()
		}
	}()
	if a.id, err = loadIdentity(&a.cfg); err != nil {
		return nil, err
	}
	if a.cipher, err = cipherFor(&a.cfg); err != nil {
		return nil, fmt.Errorf("encryption key: %w", err)
	}
	wait, stop := context.WithTimeout(ctx, startTimeout)
	defer stop()
	if a.keys, err = waitSigner(wait, sg); err != nil {
		return nil, fmt.Errorf("reach warden-signer: %w", err)
	}

	role := ha.RolePrimary
	if cfg.Standby {
		role = ha.RoleStandby
	}
	options := ha.ControllerOptions{Self: a.id.hubID, StatePath: filepath.Join(a.cfg.StateDir, haFile),
		Initial: role, Logger: a.log, OnDemote: a.demoted}
	if cfg.Standby {
		options.Promoter = promoter{a}
	}
	if a.ctrl, err = ha.NewController(options); err != nil {
		return nil, err
	}
	if cfg.HeartbeatURL != "" {
		if a.heartbeat, err = ha.NewHeartbeat(ha.HeartbeatOptions{URL: cfg.HeartbeatURL, Logger: a.log,
			Healthy: a.healthy}); err != nil {
			return nil, fmt.Errorf("heartbeat: %w", err)
		}
	}

	// A hub that started as a standby and has since taken over is a primary,
	// whatever its configuration still says.
	if a.ctrl.State().Role == ha.RoleStandby {
		if err = a.startStandby(wait); err != nil {
			return nil, err
		}
	} else {
		st, err := store.Open(wait, store.Options{Dir: a.cfg.StateDir, Cipher: a.cipher, Now: a.cfg.Now})
		if err != nil {
			return nil, fmt.Errorf("open store: %w", err)
		}
		n, err := a.buildNode(wait, st, false, "")
		if err == nil {
			err = a.takeUpTerm(wait, st)
		}
		if err != nil {
			st.Close()
			return nil, err
		}
		a.current = n
		n.start()
	}
	if a.heartbeat != nil {
		a.wg.Go(func() { a.heartbeat.Run(a.ctx) })
	}
	return a, nil
}

// waitSigner lets the signer finish starting.
func waitSigner(ctx context.Context, sg Signer) (signer.PublicKeys, error) {
	for {
		keys, err := sg.PublicKeys(ctx)
		if err == nil {
			return keys, nil
		}
		select {
		case <-ctx.Done():
			return signer.PublicKeys{}, err
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// takeUpTerm settles who leads from what the database says.
func (a *App) takeUpTerm(ctx context.Context, st *store.Store) error {
	term, holder, err := st.Term(ctx)
	if err != nil {
		return fmt.Errorf("read term: %w", err)
	}
	if term > 0 {
		if err := a.ctrl.Observe(ctx, term, holder); err != nil {
			return fmt.Errorf("take up term: %w", err)
		}
	}
	// Agents learn the first primary's term, so that a later takeover exceeds it.
	if state := a.ctrl.State(); state.Role == ha.RolePrimary && term == 0 {
		term = max(state.Term, 1)
		if err := st.AdvanceTerm(ctx, term, a.id.hubID); err != nil {
			return fmt.Errorf("record term: %w", err)
		}
		if err := a.ctrl.Observe(ctx, term, a.id.hubID); err != nil {
			return fmt.Errorf("take up term: %w", err)
		}
	}
	return nil
}

func (a *App) healthy() bool {
	n := a.acquire()
	if n == nil {
		return false
	}
	defer n.refs.Done()
	_, _, err := n.store.Term(a.ctx)
	return err == nil
}

// acquire returns the current services, which the caller releases with
// refs.Done.
func (a *App) acquire() *node {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.current != nil {
		a.current.refs.Add(1)
	}
	return a.current
}

// replace makes next the current services and retires the old ones.
func (a *App) replace(next *node) {
	a.mu.Lock()
	old := a.current
	if a.closed {
		old, next = next, nil
	} else {
		a.current = next
		if next != nil {
			next.start()
		}
	}
	if old != nil {
		// Inside the lock so that Close, which takes it, waits for this too.
		a.wg.Go(old.retire)
	}
	a.mu.Unlock()
}

func (a *App) delegate(w http.ResponseWriter, r *http.Request, handler func(*node) http.Handler) {
	n := a.acquire()
	if n == nil {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path == "/healthz" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"ok":true,"standby":%t}`+"\n", a.standbyRole())
			return
		}
		http.Error(w, "Hub is not ready yet", http.StatusServiceUnavailable)
		return
	}
	defer n.refs.Done()
	handler(n).ServeHTTP(w, r)
}

func (a *App) standbyRole() bool { return a.ctrl.State().Role != ha.RolePrimary }

// Web serves browsers, AI clients and installing servers.
func (a *App) Web() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(standbyHeader) != "" {
			a.noteStandby(r)
		}
		a.delegate(w, r, func(n *node) http.Handler { return n.api })
	})
}

// Agents serves enrolled agents, behind AgentTLS.
func (a *App) Agents() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.delegate(w, r, func(n *node) http.Handler { return n.agents })
	})
}

// Enrollment serves new agents, behind EnrollmentTLS.
func (a *App) Enrollment() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.delegate(w, r, func(n *node) http.Handler { return n.enroll })
	})
}

// Fingerprint is the SHA-256 of the hub CA's certificate, which installers pin.
func (a *App) Fingerprint() [32]byte { return pki.Fingerprint(a.id.ca.Certificate()) }

// HubID names this hub.
func (a *App) HubID() string { return a.id.hubID }

func (a *App) serverCertificate() (tls.Certificate, error) {
	var names []string
	var ips []net.IP
	add := func(host string) {
		if ip := net.ParseIP(host); ip != nil {
			ips = append(ips, ip)
		} else if host != "" {
			names = append(names, host)
		}
	}
	for _, raw := range []string{a.cfg.AgentURL, a.cfg.PublicURL} {
		if u, err := url.Parse(raw); err == nil {
			add(u.Hostname())
		}
	}
	if host, _, err := net.SplitHostPort(a.cfg.EnrollAddr); err == nil {
		add(host)
	}
	for _, ip := range a.cfg.HubAddresses {
		add(ip.String())
	}
	return a.id.ca.IssueServer(names, ips, serverCertLife)
}

// IsRevoked implements pki.Revocations with the current services. It fails
// closed while there are none.
func (a *App) IsRevoked(ctx context.Context, serverID string, serial *big.Int) (bool, error) {
	n := a.acquire()
	if n == nil {
		return true, errors.New("the hub has no database yet")
	}
	defer n.refs.Done()
	return n.gw.Revocations().IsRevoked(ctx, serverID, serial)
}

// AgentTLS is the configuration of the port enrolled agents connect to.
func (a *App) AgentTLS() (*tls.Config, error) {
	cert, err := a.serverCertificate()
	if err != nil {
		return nil, fmt.Errorf("agent listener certificate: %w", err)
	}
	trusted := []*x509.Certificate{a.id.ca.Certificate()}
	others, err := a.peerCAs()
	if err != nil {
		return nil, err
	}
	trusted = append(trusted, others...)
	return pki.AgentPortConfig(cert, trusted, a, a.cfg.Now)
}

// EnrollmentTLS is the configuration of the enrollment port.
func (a *App) EnrollmentTLS() (*tls.Config, error) {
	cert, err := a.serverCertificate()
	if err != nil {
		return nil, fmt.Errorf("enrollment listener certificate: %w", err)
	}
	return pki.EnrollmentPortConfig(cert), nil
}

// Drain ends everything that would keep a listener from shutting down: event
// streams, terminals and agent streams. No new ones are accepted.
func (a *App) Drain() {
	if n := a.acquire(); n != nil {
		defer n.refs.Done()
		n.drain()
	}
}

// Close stops the hub: connections first, then the periodic work, then the
// database. It gives up waiting when ctx ends.
func (a *App) Close(ctx context.Context) error {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return nil
	}
	a.closed = true
	old, pending := a.current, a.promoted
	a.current, a.promoted = nil, nil
	for _, n := range []*node{old, pending} {
		if n != nil {
			a.wg.Go(n.retire)
		}
	}
	a.mu.Unlock()
	a.cancel()
	finished := make(chan struct{})
	go func() {
		a.wg.Wait()
		close(finished)
	}()
	select {
	case <-finished:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("stop the hub: %w", ctx.Err())
	}
}

// demoted is called once another hub holds a higher term.
func (a *App) demoted(_ context.Context, state ha.State) {
	a.log.Warn("another hub has taken over; this one is now read only", "term", state.Term, "holder", state.Holder)
	n := a.acquire()
	if n == nil {
		return
	}
	defer n.refs.Done()
	n.terms.EndAll()
	n.alert(criticalAlert("demoted", "This hub is no longer the primary hub",
		fmt.Sprintf("Hub %s holds term %d. This hub is read-only now.", state.Holder, state.Term)))
}

// releases is the release directory, or nil.
func (a *App) releases() fs.FS {
	if a.cfg.ReleaseDir == "" {
		return nil
	}
	return os.DirFS(a.cfg.ReleaseDir)
}

// peerCAs is the other hub's CA, which enrolling agents pin beside this one.
func (a *App) peerCAs() ([]*x509.Certificate, error) {
	if a.cfg.Peer == nil {
		return nil, nil
	}
	ca, err := a.cfg.Peer.certificate()
	if err != nil {
		return nil, err
	}
	return []*x509.Certificate{ca}, nil
}

// peerHub is the other hub as agents are told of it, or nil.
func (a *App) peerHub() (*wardenv1.TrustedHub, error) {
	cas, err := a.peerCAs()
	if err != nil || len(cas) == 0 {
		return nil, err
	}
	p := a.cfg.Peer
	return &wardenv1.TrustedHub{Url: p.URL, Addresses: p.Addresses, CaDer: cas[0].Raw, Trust: p.trust()}, nil
}

// trustBundle is given to enrolling agents.
func (a *App) trustBundle() *wardenv1.TrustBundle { return trust(a.id, a.keys, a.cfg.Peer) }

func (a *App) endpoints(ctx context.Context) ([]*wardenv1.HubEndpoint, []netip.Prefix) {
	var own []string
	var cidrs []netip.Prefix
	add := func(ip netip.Addr) { cidrs = append(cidrs, netip.PrefixFrom(ip, ip.BitLen())) }
	for _, ip := range hubAddresses(ctx, &a.cfg) {
		own = append(own, ip.String())
		add(ip)
	}
	standby := a.standbyRole()
	out := []*wardenv1.HubEndpoint{{Url: a.cfg.AgentURL, Addresses: own, Standby: standby}}
	if p := a.cfg.Peer; p != nil {
		out = append(out, &wardenv1.HubEndpoint{Url: p.URL, Addresses: p.Addresses, Standby: !standby})
		for _, s := range p.Addresses {
			if ip, err := netip.ParseAddr(s); err == nil {
				add(ip)
			}
		}
	}
	return out, cidrs
}

func logger(l *slog.Logger, part string) *slog.Logger { return l.With("part", part) }
