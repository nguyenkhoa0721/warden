package runtime

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/firewall"
	"warden/internal/agent/mesh"
	"warden/internal/agent/remediate"
	"warden/internal/agent/respond"
	"warden/internal/agent/spool"
	"warden/internal/agent/update"
	"warden/internal/agent/watch"
	"warden/internal/command"
	"warden/internal/core"
	"warden/internal/signer/sshprincipal"
)

// Firewall is what the agent asks of the firewall.
type Firewall interface {
	Reconcile(ctx context.Context) error
	Apply(ctx context.Context, cmd *wardenv1.ApplyFirewall) (time.Time, error)
	Confirm(ctx context.Context, revision uint64) error
	Rollback(ctx context.Context, revision uint64) error
	SyncBansFrom(ctx context.Context, src firewall.BanSource, cmd *wardenv1.SyncBans) (firewall.BanResult, error)
	Bans(ctx context.Context) ([]*wardenv1.Ban, error)
	SyncAllowlist(ctx context.Context, cmd *wardenv1.SyncAllowlist) error
	Isolate(ctx context.Context, cmd *wardenv1.IsolateServer) error
	Release(ctx context.Context) error
	BlockPeer(ctx context.Context, cmd *wardenv1.BlockIsolatedPeer) error
	ReleasePeer(ctx context.Context, cmd *wardenv1.ReleaseIsolatedPeer) error
	Status(ctx context.Context) (firewall.Status, error)
}

// Checks runs the built-in, read-only checks.
type Checks interface {
	Run(ctx context.Context, name string) ([]byte, error)
}

// Mesh is what the agent asks of the WireGuard mesh.
type Mesh interface {
	Apply(ctx context.Context, spec *wardenv1.SyncMesh) error
	SetRelayRole(ctx context.Context, role *wardenv1.SetRelayRole) error
	RemovePeer(ctx context.Context, serverID string) error
	Status() []*wardenv1.MeshPeerStatus
	TestPath(ctx context.Context, cmd *wardenv1.TestPath) (mesh.PathResult, error)
}

// Responder acts on workloads.
type Responder interface {
	Freeze(ctx context.Context, ref *wardenv1.WorkloadRef, class wardenv1.CommandClass) (respond.Method, error)
	Unfreeze(ctx context.Context, ref *wardenv1.WorkloadRef) error
	Kill(ctx context.Context, p *wardenv1.ProcessRef) error
	RestartUnit(ctx context.Context, unit string) error
	Snapshot(ctx context.Context) ([]byte, error)
}

// Remediator carries out the repairs a person approved.
type Remediator interface {
	PackagesBusy(ctx context.Context) (bool, error)
	UpdatePackages(ctx context.Context, packages []string) (remediate.PackageReport, error)
	RemoveSSHKey(ctx context.Context, user, fingerprint string) (remediate.KeyReport, error)
	RemoveJob(ctx context.Context, path, sha256 string) (remediate.JobReport, error)
}

// Traps places the desired traps.
type Traps interface {
	Set(ctx context.Context, traps []*wardenv1.Trap) error
}

// AppSec switches web request filtering and says what is left to do by hand.
type AppSec interface {
	Set(ctx context.Context, mode wardenv1.AppSecMode) (string, error)
}

// Updater replaces the agent binary.
type Updater interface {
	Install(ctx context.Context, req update.Request) error
	State() (update.State, error)
	Confirm(ctx context.Context) error
	Clear() error
}

// Deps are the parts of the machine the agent drives. A nil one makes the
// commands that need it fail.
type Deps struct {
	Firewall  Firewall
	Mesh      Mesh
	Responder Responder
	// Remediator is nil where there is no systemd.
	Remediator Remediator
	Traps      Traps
	AppSec     AppSec
	Updater    Updater
	Checks     Checks
	// Host describes this server for Hello.
	Host func(ctx context.Context) (*wardenv1.HostInfo, error)
	// Ports lists listening ports for state reports.
	Ports func(ctx context.Context) ([]*wardenv1.ListeningPort, error)
	// SSHListen lists where sshd listens, the best one to reach it first.
	SSHListen func(ctx context.Context) []netip.AddrPort
}

// Timing holds every period of the agent. Zero values take the defaults.
type Timing struct {
	Heartbeat    time.Duration // 15s
	Flush        time.Duration // 2s
	State        time.Duration // 1m
	Settle       time.Duration // 45s: how long a sent result waits
	AckTimeout   time.Duration // 1m
	SendTimeout  time.Duration // 30s
	BackoffMin   time.Duration // 1s
	BackoffMax   time.Duration // 1m
	LeaderLost   time.Duration // 1m before the standby is told
	ModuleDelay  time.Duration // 1s
	Tick         time.Duration // 1s
	TunnelIdle   time.Duration // 10m
	TunnelTotal  time.Duration // 1h
	TunnelBytes  int64         // 1 GiB
	TunnelMax    int           // 4
	RenewRetry   time.Duration // 1h
	ShutdownWait time.Duration // 8s
}

func or[T comparable](v, d T) T {
	var zero T
	if v == zero {
		return d
	}
	return v
}

func (t Timing) withDefaults() Timing {
	t.Heartbeat = or(t.Heartbeat, 15*time.Second)
	t.Flush = or(t.Flush, 2*time.Second)
	t.State = or(t.State, time.Minute)
	t.Settle = or(t.Settle, 45*time.Second)
	t.AckTimeout = or(t.AckTimeout, time.Minute)
	t.SendTimeout = or(t.SendTimeout, 30*time.Second)
	t.BackoffMin = or(t.BackoffMin, time.Second)
	t.BackoffMax = or(t.BackoffMax, time.Minute)
	t.LeaderLost = or(t.LeaderLost, time.Minute)
	t.ModuleDelay = or(t.ModuleDelay, time.Second)
	t.Tick = or(t.Tick, time.Second)
	t.TunnelIdle = or(t.TunnelIdle, 10*time.Minute)
	t.TunnelTotal = or(t.TunnelTotal, time.Hour)
	t.TunnelBytes = or(t.TunnelBytes, 1<<30)
	t.TunnelMax = or(t.TunnelMax, 4)
	t.RenewRetry = or(t.RenewRetry, time.Hour)
	t.ShutdownWait = or(t.ShutdownWait, 8*time.Second)
	return t
}

// Config configures an Agent.
type Config struct {
	StateDir string
	SSHDir   string // sshprincipal.Dir when empty
	Version  string
	Logger   *slog.Logger
	Now      func() time.Time
	// SafeMode forces safe mode, as the unit systemd falls back to does.
	SafeMode     bool
	NotifySocket string
	Watchdog     time.Duration
	Spool        spool.Options
	Timing       Timing
}

// ErrRestart means the agent stopped so that a new binary can start.
var ErrRestart = errors.New("restart to run the new version")

const maxQueuedCommands = 16

// Agent is the running agent. Create it with New, add its modules, then Run.
type Agent struct {
	cfg  Config
	deps Deps
	log  *slog.Logger
	now  func() time.Time
	t    Timing

	id       *identity
	journal  *journal
	verifier *command.Verifier
	spool    *spool.Spool
	results  *outbox
	baseline *diskBaseline
	own      *OwnWrites
	emitter  *watch.Emitter
	sup      *supervisor
	pulse    *pulse
	bans     *banBook
	tunnels  *tunnels

	safe    bool
	started time.Time
	modules []Module
	links   []*link // under mu: an approved command may add one
	spawn   func(*link)
	reached map[string]*dialMemory // under mu, by hub
	jobs    chan job
	restart chan struct{}

	stateGen atomic.Uint64
	checking string // ID of the check that is running, under mu
	updating string // ID of the running package update, under mu
	checks   sync.WaitGroup

	mu           sync.Mutex
	leader       string
	leaderSeen   time.Time // last time the leader was connected
	applied      *pendingApply
	applyDone    time.Time
	dropped      uint64
	unwritten    uint64    // records lost for reasons the spool does not count
	lost         uint64    // losses already seen by a heartbeat
	lostAt       time.Time // when that number last grew
	outcomeAfter bool      // the update outcome still waits for a connection
	runCtx       context.Context
}

type pendingApply struct {
	commandID string
	revision  uint64
	deadline  time.Time
}

// New loads the identity and state of an enrolled server. It starts nothing.
func New(cfg Config, deps Deps) (*Agent, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.SSHDir == "" {
		cfg.SSHDir = sshprincipal.Dir
	}
	a := &Agent{cfg: cfg, deps: deps, log: cfg.Logger, now: cfg.Now, t: cfg.Timing.withDefaults(),
		jobs: make(chan job, maxQueuedCommands), restart: make(chan struct{}, 1)}
	a.started = a.now()
	a.leaderSeen = a.started
	if err := privateDir(cfg.StateDir); err != nil {
		return nil, err
	}
	var err error
	if a.id, err = loadIdentity(cfg.StateDir); err != nil {
		return nil, err
	}
	if a.journal, err = openJournal(cfg.StateDir); err != nil {
		return nil, fmt.Errorf("open command state: %w", err)
	}
	if a.verifier, err = command.NewVerifier(a.id.serverID, a.id.trust, a.journal, a.now); err != nil {
		return nil, err
	}
	if a.spool, err = spool.Open(filepath.Join(cfg.StateDir, "spool"), cfg.Spool); err != nil {
		return nil, err
	}
	if a.results, err = openOutbox(cfg.StateDir, a.now); err != nil {
		return nil, err
	}
	if a.baseline, err = newDiskBaseline(cfg.StateDir); err != nil {
		return nil, err
	}
	a.own = NewOwnWrites(cfg.StateDir)
	a.emitter = watch.NewEmitter(a.enqueueEvent, a.now, 0, 0)
	a.sup = &supervisor{log: a.log, now: a.now, emit: a.Emit, delay: a.t.ModuleDelay}
	a.pulse = newPulse(time.Now)
	a.bans = newBanBook(cfg.StateDir, deps.Firewall, a.enqueueEvent, a.now)
	a.tunnels = newTunnels(a)

	hubs := a.id.endpoints()
	a.leader = defaultLeader(hubs)
	var saved struct{ URL string }
	if err := loadJSON(filepath.Join(cfg.StateDir, "leader.json"), &saved); err != nil {
		a.log.Warn("read leader", "error", err)
	}
	for _, h := range hubs {
		if h.GetUrl() == saved.URL {
			a.leader = saved.URL
		}
		a.links = append(a.links, newLink(a, h.GetUrl()))
	}
	return a, nil
}

func defaultLeader(hubs []*wardenv1.HubEndpoint) string {
	for _, h := range hubs {
		if !h.GetStandby() {
			return h.GetUrl()
		}
	}
	return hubs[0].GetUrl()
}

// ServerID is the identity in the agent's certificate.
func (a *Agent) ServerID() string { return a.id.serverID }

// Baseline is where watchers keep their snapshots.
func (a *Agent) Baseline() watch.Baseline { return a.baseline }

// OwnWrites is where changes the agent makes to watched files are announced.
func (a *Agent) OwnWrites() *OwnWrites { return a.own }

// HubHosts are the URL and saved addresses of every hub.
func (a *Agent) HubHosts() []*wardenv1.HubEndpoint { return a.id.endpoints() }

func (a *Agent) hubLinks() []*link {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.links)
}

// dialMemory is where the last connection to a hub went.
func (a *Agent) dialMemory(url string) *dialMemory {
	a.mu.Lock()
	defer a.mu.Unlock()
	key := hubKey(url)
	if a.reached == nil {
		a.reached = map[string]*dialMemory{}
	}
	if a.reached[key] == nil {
		a.reached[key] = &dialMemory{}
	}
	return a.reached[key]
}

// connectHubs starts a connection to each new hub and renews the others.
func (a *Agent) connectHubs(urls []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, u := range urls {
		if i := slices.IndexFunc(a.links, func(l *link) bool { return l.url == u }); i >= 0 {
			a.links[i].redial()
			continue
		}
		l := newLink(a, u)
		a.links = append(a.links, l)
		if a.spawn != nil {
			a.spawn(l)
		}
	}
}

// Emit takes an event from a watcher. It never blocks on the network.
func (a *Agent) Emit(ev *wardenv1.Event) { a.own.filter(a.emitter.Emit)(ev) }

// AddModule registers a module. Call it before Run.
func (a *Agent) AddModule(m Module) { a.modules = append(a.modules, m) }

// SetDeps completes dependencies that need the agent to be built first.
func (a *Agent) SetDeps(deps Deps) {
	a.deps = deps
	a.bans.fw = deps.Firewall
}

func (a *Agent) enqueueEvent(ev *wardenv1.Event) { _ = a.queueEvent(ev) }

// queueEvent says whether the event was stored, for whoever must not forget it
// until it is.
func (a *Agent) queueEvent(ev *wardenv1.Event) error {
	// Below a few percent of free disk the spool keeps only its critical
	// class. An indicator of attack must not be what gets thrown away there,
	// so High queues with Critical; the spool's size limit still bounds both.
	class := spool.Event
	if ev.GetSeverity() >= wardenv1.Severity_SEVERITY_HIGH {
		class = spool.Critical
	}
	return a.enqueue(ev.GetId(), class, ev)
}

// Record IDs of anything but events carry a prefix saying what they hold.
const (
	metricsPrefix = "m:"
	trafficPrefix = "t:"
)

// AddMetrics queues one sample.
func (a *Agent) AddMetrics(s *wardenv1.MetricsSample) {
	_ = a.enqueue(metricsPrefix+uuid.NewString(), spool.Metrics, s)
}

// AddTraffic queues traffic observations. They are dropped with the metrics
// when room runs out.
func (a *Agent) AddTraffic(obs []*wardenv1.TrafficObservation) {
	for chunk := range slices.Chunk(obs, 500) {
		_ = a.enqueue(trafficPrefix+uuid.NewString(), spool.Metrics, &wardenv1.TrafficReport{Observations: chunk})
	}
}

func (a *Agent) enqueue(id string, class spool.Class, m proto.Message) error {
	data, err := proto.Marshal(m)
	if err == nil {
		err = a.spool.Append(spool.Record{ID: id, Class: class, Data: data})
	}
	if err != nil {
		// A full disk would otherwise log once for every event.
		a.mu.Lock()
		a.dropped++
		if !errors.Is(err, spool.ErrDiskLow) && !errors.Is(err, spool.ErrFull) {
			a.unwritten++
		}
		n := a.dropped
		a.mu.Unlock()
		if n&(n-1) == 0 {
			a.log.Warn("record not queued", "error", err, "dropped", n)
		}
		return err
	}
	if class != spool.Metrics {
		a.wake()
	}
	return nil
}

// droppingFor is how long after its last loss the spool still counts as
// dropping.
const droppingFor = 5 * time.Minute

// moduleStatuses is what the heartbeat says about the agent's parts. A spool
// that is losing records is one of them: otherwise only the local log knows.
func (a *Agent) moduleStatuses() []*wardenv1.ModuleStatus {
	out := a.sup.statuses()
	spooled := a.spool.Stats().Dropped
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if total := spooled + a.unwritten; total > a.lost {
		a.lost, a.lostAt = total, now
	}
	if a.lost > 0 && now.Sub(a.lostAt) < droppingFor {
		out = append(out, &wardenv1.ModuleStatus{Name: "spool",
			Detail: fmt.Sprintf("dropping records: %d lost since the agent started", a.lost)})
	}
	return out
}

func (a *Agent) wake() {
	for _, l := range a.hubLinks() {
		l.poke()
	}
}

func (a *Agent) leaderURL() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.leader
}

func (a *Agent) setLeader(u string) error {
	if err := saveJSON(filepath.Join(a.cfg.StateDir, "leader.json"), struct{ URL string }{u}); err != nil {
		return err
	}
	a.mu.Lock()
	a.leader = u
	a.leaderSeen = a.now()
	a.mu.Unlock()
	a.wake()
	return nil
}

// SafeMode reports whether only the essentials are running.
func (a *Agent) SafeMode() bool { return a.safe }

// Run protects the server and serves the hubs until ctx ends, then stops
// within a few seconds. It never removes firewall rules on the way out.
func (a *Agent) Run(ctx context.Context) error {
	crashed, err := recordStart(a.cfg.StateDir, a.now())
	if err != nil {
		a.log.Error("record start", "error", err)
	}
	a.safe = a.cfg.SafeMode || crashed
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	a.runCtx = ctx

	// The firewall comes first: it must be right before anything can take
	// time or fail.
	if a.deps.Firewall != nil {
		rctx, rcancel := context.WithTimeout(ctx, 30*time.Second)
		err := guard(rctx, a.deps.Firewall.Reconcile, a.log)
		rcancel()
		if err != nil {
			a.log.Error("reconcile firewall", "error", err)
		}
	}
	if err := a.id.installSSHCA(a.cfg.SSHDir, a.own); err != nil {
		a.log.Error("install SSH CA", "error", err)
	}
	if a.safe {
		a.log.Error("safe mode: only the firewall, the hub connection and self-update run")
		a.Emit(watch.Critical(core.EventAgentSafeMode, "warden-agent", map[string]string{}))
	}
	a.resume()

	var wg sync.WaitGroup
	goroutine := func(f func()) {
		wg.Add(1)
		go func() { defer wg.Done(); f() }()
	}
	for _, m := range a.modules {
		if !a.safe || m.Essential {
			a.sup.start(ctx, m)
		}
	}
	goroutine(func() { a.worker(ctx) })
	a.mu.Lock()
	// Also called by the worker, which wg is still counting then.
	a.spawn = func(l *link) { goroutine(func() { l.run(ctx) }) }
	for _, l := range a.links {
		a.spawn(l)
	}
	a.mu.Unlock()
	goroutine(func() { a.mainLoop(ctx) })
	goroutine(func() {
		a.pulse.feed(ctx, a.cfg.NotifySocket, a.cfg.Watchdog, func(name string) {
			a.log.Error("watchdog not fed", "stalled", name)
		})
	})
	if err := sdNotify(a.cfg.NotifySocket, "READY=1"); err != nil {
		a.log.Warn("notify systemd", "error", err)
	}

	var result error
	select {
	case <-ctx.Done():
	case <-a.restart:
		result = ErrRestart
	}
	_ = sdNotify(a.cfg.NotifySocket, "STOPPING=1")
	cancel()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		a.checks.Wait() // only the worker, now ended, starts one
		a.tunnels.wait()
		a.sup.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		if err := a.spool.Close(); err != nil {
			a.log.Warn("close spool", "error", err)
		}
	case <-time.After(a.t.ShutdownWait):
		a.log.Error("stopping without waiting any longer")
	}
	if err := recordStop(a.cfg.StateDir); err != nil {
		a.log.Error("record stop", "error", err)
	}
	return result
}

// resume settles what the previous run left unfinished.
func (a *Agent) resume() {
	var st update.State
	if a.deps.Updater != nil {
		var err error
		if st, err = a.deps.Updater.State(); err != nil {
			a.log.Error("read update state", "error", err)
		}
	}
	for _, e := range a.journal.interrupted() {
		// An update command is interrupted on purpose; its outcome is the
		// update's.
		if e.Kind != "update_agent" || st.CommandID != e.ID {
			a.complete(e.ID, e.Kind, wardenv1.CommandResult_STATUS_FAILED, "interrupted by an agent restart", nil)
		}
	}
	switch {
	case st.Status == update.Pending && st.To == a.cfg.Version:
		a.outcomeAfter = true
	case st.Status != "":
		a.settleUpdate()
	}
}

// settleUpdate reports how the last update ended and forgets it.
func (a *Agent) settleUpdate() {
	st, err := a.deps.Updater.State()
	if err != nil || st.Status == "" {
		return
	}
	status, reason := wardenv1.CommandResult_STATUS_SUCCEEDED, ""
	if st.Status != update.Confirmed {
		status, reason = wardenv1.CommandResult_STATUS_ROLLED_BACK, "the previous version was restored"
	}
	a.complete(st.CommandID, "update_agent", status, reason, nil)
	if err := a.deps.Updater.Clear(); err != nil {
		a.log.Error("clear update state", "error", err)
	}
}

// connected is told that the leader welcomed this run.
func (a *Agent) connected(ctx context.Context) {
	a.mu.Lock()
	wait := a.outcomeAfter
	a.outcomeAfter = false
	a.mu.Unlock()
	if !wait {
		return
	}
	if err := a.deps.Updater.Confirm(ctx); err != nil {
		a.log.Error("confirm update", "error", err)
	}
	// Still pending means it was too late: the guard needs the record.
	if st, err := a.deps.Updater.State(); err == nil && st.Status == update.Confirmed {
		a.settleUpdate()
	}
}

func (a *Agent) mainLoop(ctx context.Context) {
	tick := time.NewTicker(a.t.Tick)
	defer tick.Stop()
	var renewAt time.Time
	for {
		a.pulse.beat("main", a.t.Tick+20*time.Second)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		a.spool.Stats() // a spool stuck on its disk must stop the watchdog
		a.checkApply(ctx)
		if now := a.now(); now.After(renewAt) {
			_, leaf, _ := a.id.credentials()
			if pkiNeedsRenewal(leaf, now) {
				rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
				err := a.renew(rctx)
				cancel()
				if err != nil {
					a.log.Warn("renew certificate", "error", err, "expires", leaf.NotAfter)
				}
				renewAt = now.Add(a.t.RenewRetry)
			}
		}
	}
}

// checkApply reports a firewall change the timer has undone.
func (a *Agent) checkApply(ctx context.Context) {
	a.mu.Lock()
	p := a.applied
	a.mu.Unlock()
	if p == nil || a.now().Before(p.deadline.Add(2*time.Second)) {
		return
	}
	sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	st, err := a.deps.Firewall.Status(sctx)
	if err != nil || st.Pending {
		return
	}
	a.clearApply()
	if st.Firewall.GetRevision() != p.revision {
		a.publish(&wardenv1.CommandResult{CommandId: p.commandID, Status: wardenv1.CommandResult_STATUS_ROLLED_BACK, Error: "not confirmed in time"})
	}
}

func (a *Agent) clearApply() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.applied = nil
}

func (a *Agent) publish(r *wardenv1.CommandResult) {
	if err := a.results.add(r); err != nil {
		a.log.Error("store command result", "error", err)
	}
	a.stateGen.Add(1)
	a.wake()
}

func (a *Agent) complete(id, kind string, status wardenv1.CommandResult_Status, reason string, output []byte) {
	if err := a.journal.finish(journalEntry{ID: id, Kind: kind, Status: status, Error: reason}); err != nil {
		a.log.Error("record command result", "error", err)
	}
	a.publish(&wardenv1.CommandResult{CommandId: id, Status: status, Error: reason, Output: output})
}

// hubOrigin finds the hub a URL belongs to. exact says it is the agent port
// itself, where the pinned CA and client certificate apply.
func (a *Agent) hubOrigin(raw string) (hub *wardenv1.HubEndpoint, exact bool, err error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil {
		return nil, false, errors.New("not an https URL")
	}
	for _, h := range a.id.endpoints() {
		hu, err := url.Parse(h.GetUrl())
		if err != nil || hu.Hostname() != u.Hostname() {
			continue
		}
		if hu.Host == u.Host {
			return h, true, nil
		}
		if p := u.Port(); p == "" || p == "443" {
			return h, false, nil
		}
	}
	return nil, false, errors.New("not on a hub")
}
