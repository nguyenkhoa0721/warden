package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/api"
	"warden/internal/hub/auth"
	"warden/internal/hub/gateway"
	"warden/internal/hub/mcp"
	"warden/internal/hub/ops"
	"warden/internal/hub/store"
	"warden/internal/hub/terminal"
	"warden/internal/version"
)

const (
	retireTimeout = 30 * time.Second
	mirrorEvery   = time.Minute
	recordingDir  = "recordings"
)

// node is the services over one open database.
type node struct {
	app     *App
	store   *store.Store
	standby bool
	viewDir string // a standby's copy, removed with the node

	gw     *gateway.Gateway
	ops    *ops.Service
	api    *api.Server
	agents http.Handler
	enroll http.Handler
	broker *api.Broker
	mcp    *mcp.Server // nil on a standby
	terms  *terminal.Manager
	dir    *directory // nil on a standby

	integrations *integrations

	ctx    context.Context
	cancel context.CancelFunc
	jobs   sync.WaitGroup
	refs   sync.WaitGroup // requests being served
}

// buildNode makes the services over st. Nothing periodic runs until start.
func (a *App) buildNode(ctx context.Context, st *store.Store, standby bool, viewDir string) (*node, error) {
	n := &node{app: a, store: st, standby: standby, viewDir: viewDir, broker: api.NewBroker(a.cfg.Stream)}
	n.ctx, n.cancel = context.WithCancel(a.ctx)
	if err := n.build(ctx); err != nil {
		n.cancel()
		return nil, err
	}
	return n, nil
}

func (n *node) build(ctx context.Context) error {
	a := n.app
	cfg := &a.cfg
	var err error
	n.integrations = &integrations{n: n}

	endpoints, hubCIDRs := a.endpoints(ctx)
	peer, err := a.peerHub()
	if err != nil {
		return err
	}
	n.gw, err = gateway.New(ctx, gateway.Config{Store: n.store, CA: a.id.ca, Peer: peer, HubID: a.id.hubID, HubKey: a.id.hubKey,
		Trust: a.trustBundle(), Endpoints: endpoints, HubCIDRs: hubCIDRs, AdminCIDRs: cfg.AdminCIDRs, Leader: a.ctrl,
		Standby: n.standby, BehindProxy: cfg.AgentsBehindProxy, Notifier: n.integrations, Changed: n.broker.Publish, Log: logger(a.log, "gateway"), Now: cfg.Now})
	if err != nil {
		return fmt.Errorf("gateway: %w", err)
	}
	n.agents, n.enroll = n.gw.AgentHandler(), n.gw.EnrollHandler()

	var users auth.Users
	var sessions auth.Sessions
	var apiDir api.Directory
	var opsDir ops.Directory
	if n.standby {
		d := standbyDirectory{a.counts}
		users, sessions, apiDir, opsDir = a.counts, a.sessions, d, d
	} else {
		n.dir = &directory{signer: a.signer, store: n.store}
		users, sessions, apiDir, opsDir = n.dir, storeSessions{n.store}, primaryDirectory{n.dir}, n.dir
	}
	origins := []string{cfg.PublicURL}
	if cfg.Peer != nil && cfg.Peer.PublicURL != "" {
		origins = append(origins, cfg.Peer.PublicURL)
	}
	a.signIns.load(ctx, n.door())
	authn := a.standbyAuth
	if !n.standby || authn == nil {
		authn, err = auth.New(auth.Config{RPID: cfg.RPID, DisplayName: "Warden", Origins: origins,
			Origin: cfg.PublicURL, Users: users, Sessions: sessions, Now: cfg.Now, Known: a.signIns.known})
		if err != nil {
			return fmt.Errorf("sign-in: %w", err)
		}
		if n.standby {
			// Kept across views so that a sign-in under way survives.
			a.standbyAuth = authn
		}
	}

	if !n.standby {
		if err := sealProbe(ctx, n.store); err != nil {
			return fmt.Errorf("record the key probe: %w", err)
		}
	}

	if err := n.integrations.prepare(); err != nil {
		return err
	}
	opsConfig := ops.Config{Store: n.store, Gateway: n.gw, Signer: a.signer, Directory: opsDir, Takeover: takeover{a},
		RPID: cfg.RPID, HubURL: cfg.PublicURL, CAFingerprint: a.Fingerprint(),
		ReplicationConfigured: cfg.Replica != nil, Peer: peer, Alerts: n.integrations.dispatcher, Probes: n.integrations,
		Defence: n.integrations, Changed: n.broker.Publish, Log: logger(a.log, "ops"), Now: cfg.Now}
	// Kept recordings can be read although new ones are no longer made.
	recordings := &terminal.Recorder{Dir: filepath.Join(cfg.StateDir, recordingDir), Cipher: a.cipher}
	if !n.standby {
		opsConfig.Recordings = recordings
	}
	if port, ok := portOf(cfg.AgentURL); ok {
		opsConfig.HubPort = uint32(port)
	}
	if cfg.ReleaseDir != "" {
		opsConfig.Releases = a.release
	}
	// Interfaces stay nil unless there is something behind them.
	opsConfig.Disk = n.integrations.diskSpace
	// n.terms is made below; nobody is signed out before the node serves.
	opsConfig.SignOut = func(userID string, keep []byte) {
		n.terms.EndOthers(userID, keep)
		n.broker.EndUser(userID, keep)
	}
	if n.integrations.replication != nil {
		opsConfig.Replication = n.integrations.replication
	}
	if n.integrations.restore != nil {
		opsConfig.RestoreTest = n.integrations.restore
	}
	if n.ops, err = ops.New(opsConfig); err != nil {
		return err
	}

	record := func(context.Context, string, string) error { return nil }
	var recorder *terminal.Recorder
	if cfg.RecordTerminals && !n.standby {
		recorder = recordings
		record = n.store.EndTerminalSession
	}
	alive := func(ctx context.Context, hash []byte) (auth.User, bool) {
		s, err := sessions.Session(ctx, hash)
		// The idle limit too: a terminal or an open page must not outlive it.
		if err != nil || !cfg.Now().Before(s.CreatedAt.Add(sessionLife)) || !cfg.Now().Before(s.LastSeenAt.Add(auth.MaxIdle)) {
			return auth.User{}, false
		}
		u, err := users.User(ctx, s.UserID)
		return u, err == nil
	}
	n.terms, err = terminal.New(terminal.Config{Origin: cfg.PublicURL, Take: n.ops.TakeTerminal,
		Allowed: func(ctx context.Context, hash []byte, userID string) bool {
			u, ok := alive(ctx, hash)
			return ok && u.ID == userID && u.Role.Allows(auth.RoleOperator) && !a.standbyRole()
		},
		Typed: func(ctx context.Context, hash []byte) {
			if err := sessions.TouchSession(ctx, hash, cfg.Now()); err != nil {
				n.app.log.Warn("touch session", "error", err)
			}
		},
		HostKeys: n.gw, Recorder: recorder, Recorded: record, Log: logger(a.log, "terminal")})
	if err != nil {
		return err
	}

	apiConfig := api.Config{Ops: n.ops, Auth: authn, Signer: a.signer, Directory: apiDir,
		Hub: func(context.Context) api.HubState {
			s := a.ctrl.State()
			return api.HubState{Standby: s.Role != "primary", Version: version.Version, Term: s.Term}
		},
		Alive: func(ctx context.Context, hash []byte) bool {
			_, ok := alive(ctx, hash)
			return ok
		},
		Origin: cfg.PublicURL, TrustedProxies: cfg.TrustedProxies,
		EnrollAddr: cfg.EnrollAddr, Releases: a.releases(), Stream: n.broker, Terminals: n.terms, UI: cfg.UI,
		SettingsChanged: n.integrations.reload, Prepared: a.holdView, Limits: a.limits, SignIns: nodeSignIns{n}, Log: logger(a.log, "api")}
	if !n.standby {
		if n.integrations.receiver != nil {
			apiConfig.Coolify = n.integrations.receiver
			apiConfig.Deploys = n.integrations.deploys
		}
		server, err := mcp.New(mcp.Config{Ops: n.ops, Clients: n.store, PublicURL: cfg.PublicURL,
			AllowFrom: n.mayUseMCP, Version: version.Version, Log: logger(a.log, "mcp"), Now: cfg.Now})
		if err != nil {
			return err
		}
		n.mcp = server
		apiConfig.AIChanged = func(clientID string) {
			if clientID == "" {
				server.RevokeAll()
			} else {
				server.RevokeClient(clientID)
			}
		}
	}
	apiConfig.MCP = n.serveMCP()
	if n.api, err = api.New(apiConfig); err != nil {
		return err
	}
	if n.dir != nil {
		if err := n.dir.Refresh(ctx, nil); err != nil {
			a.log.Warn("mirror the signer's registry", "error", err)
		}
	}
	return nil
}

// serveMCP answers AI clients where this hub commands, and says it cannot in
// the way OAuth and MCP clients read where it does not.
func (n *node) serveMCP() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.mcp == nil || n.app.standbyRole() {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusServiceUnavailable)
			io.WriteString(w, `{"error":"temporarily_unavailable","error_description":"this hub is a read-only standby"}`+"\n")
			return
		}
		n.mcp.ServeHTTP(w, r)
	})
}

// settingMCPCIDRs adds addresses AI clients may connect from, a JSON list.
const settingMCPCIDRs = "network.mcp_cidrs"

// mayUseMCP limits AI clients to the configured and administrators' addresses,
// the allowlist and the fleet's own WireGuard addresses.
func (n *node) mayUseMCP(ip netip.Addr) bool {
	ctx, cancel := context.WithTimeout(n.ctx, 5*time.Second)
	defer cancel()
	ip = ip.Unmap()
	contains := func(p netip.Prefix) bool { return p.Contains(ip) }
	if slices.ContainsFunc(n.app.cfg.AdminCIDRs, contains) ||
		slices.ContainsFunc(n.integrations.prefixes(ctx, gateway.SettingAdminCIDRs), contains) ||
		slices.ContainsFunc(n.integrations.prefixes(ctx, settingMCPCIDRs), contains) {
		return true
	}
	allow, err := n.store.Allowlist(ctx)
	if err != nil {
		return false
	}
	for _, e := range allow {
		if p, err := gateway.ParsePrefix(e.CIDR); err == nil && p.Contains(ip) {
			return true
		}
	}
	servers, err := n.store.Servers(ctx)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(servers, func(s store.Server) bool { return s.MeshIP != "" && s.MeshIP == ip.String() })
}

func (n *node) run(f func(ctx context.Context)) {
	n.jobs.Go(func() { f(n.ctx) })
}

func (n *node) failing(name string, f func(ctx context.Context) error) {
	n.run(func(ctx context.Context) {
		if err := f(ctx); err != nil && ctx.Err() == nil {
			n.app.log.Error("job stopped", "job", name, "error", err)
		}
	})
}

// start begins the periodic work.
func (n *node) start() {
	n.failing("alerts", n.integrations.dispatcher.Run)
	if n.standby {
		return
	}
	n.failing("gateway", n.gw.Run)
	n.failing("operations", n.ops.Run)
	n.run(func(ctx context.Context) {
		every(ctx, mirrorEvery, func() {
			if err := n.dir.Refresh(ctx, nil); err != nil && ctx.Err() == nil {
				n.app.log.Warn("mirror the signer's registry", "error", err)
			}
		})
	})
	n.run(func(ctx context.Context) {
		every(ctx, time.Minute, func() { n.app.signIns.flush(ctx, n.door()) })
	})
	n.integrations.start()
}

func every(ctx context.Context, d time.Duration, f func()) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			f()
		}
	}
}

// drain ends the long-lived connections.
func (n *node) drain() {
	n.broker.Close()
	n.terms.Close()
	for _, id := range n.gw.Connected() {
		n.gw.Disconnect(id)
	}
}

// retire stops the node: connections, requests, periodic work, database.
func (n *node) retire() {
	n.drain()
	idle := make(chan struct{})
	go func() {
		n.refs.Wait()
		close(idle)
	}()
	deadline := time.After(retireTimeout)
	again := time.NewTicker(time.Second)
	defer again.Stop()
wait:
	for {
		select {
		case <-idle:
			break wait
		case <-again.C:
			// An agent may have connected as the node was replaced.
			for _, id := range n.gw.Connected() {
				n.gw.Disconnect(id)
			}
		case <-deadline:
			n.app.log.Warn("requests still running; closing the database anyway")
			break wait
		}
	}
	n.cancel()
	n.jobs.Wait()
	if err := n.close(); err != nil {
		n.app.log.Error("close database", "error", err)
	}
}

func (n *node) close() error {
	n.cancel()
	err := n.store.Close()
	if n.viewDir != "" {
		err = errors.Join(err, os.RemoveAll(n.viewDir))
	}
	return err
}

// sealProbe keeps one secret that only needs this hub's key to open. A standby
// that cannot open it could open none of the others after a takeover. It is
// never rewritten, so that a hub that took over without the key still says so.
func sealProbe(ctx context.Context, st *store.Store) error {
	_, err := st.Secret(ctx, ops.SettingKeyProbe)
	if errors.Is(err, store.ErrNotFound) {
		return st.SetSecret(ctx, ops.SettingKeyProbe, []byte("warden"))
	}
	return nil
}

// release describes the agent release for one architecture.
func (a *App) release(_ context.Context, want, arch string) (*wardenv1.UpdateAgent, error) {
	dir := a.releases()
	manifest, err := readRelease(dir, "MANIFEST")
	if err != nil {
		return nil, err
	}
	signature, err := readRelease(dir, "MANIFEST.sig")
	if err != nil {
		return nil, err
	}
	name := "warden-agent-linux-" + arch
	var sum []byte
	var have string
	for line := range strings.Lines(string(manifest)) {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "version" {
			have = fields[1]
		}
		if len(fields) == 2 && fields[1] == name {
			if sum, err = hex.DecodeString(fields[0]); err != nil || len(sum) != sha256.Size {
				return nil, errors.New("the release manifest is damaged")
			}
		}
	}
	if have != want || sum == nil {
		return nil, errors.New("the release directory does not hold version " + strconv.Quote(want))
	}
	return &wardenv1.UpdateAgent{Version: want, Url: a.cfg.PublicURL + "/release/" + name, Sha256: sum,
		ReleaseSignature: signature}, nil
}

func readRelease(dir fs.FS, name string) ([]byte, error) {
	f, err := dir.Open(name)
	if err != nil {
		return nil, fmt.Errorf("read release: %w", err)
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 64<<10))
}
