// Package firewall enforces Warden's rules on the machine it runs on.
//
// It owns two nftables tables and nothing else: inet warden, the allow list
// with its bans, and inet warden_isolate, which cuts a suspect server, or a
// suspect peer, off from everything. A change to the first is provisional until
// confirmed: before it is applied, a systemd timer is started that runs
// "warden-fw rollback" without needing this process to be alive.
//
// The agent runtime creates one Manager, calls Run in a goroutine, and calls
// the other methods as commands arrive. All methods are safe for concurrent
// use, also alongside warden-fw, with which they share a file lock.
package firewall

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/firewall/plan"
)

// Defaults for Options.
const (
	DefaultStateDir       = "/var/lib/warden"
	DefaultRollbackBinary = "/usr/local/bin/warden-fw"
)

// Bounds on ApplyFirewall.confirm_within.
const (
	DefaultConfirmWithin = time.Minute
	MinConfirmWithin     = 5 * time.Second
	MaxConfirmWithin     = 10 * time.Minute
)

// Errors a caller can act on.
var (
	// ErrInvalid marks a specification, ban or isolation order that was refused.
	ErrInvalid = plan.ErrInvalid
	// ErrLockout marks a change that would cut off access that must be kept.
	ErrLockout = errors.New("change would lose required access")
	// ErrSSHPortUnknown marks a policy refused because nothing says which
	// port it has to keep open. It is an ErrLockout.
	ErrSSHPortUnknown = fmt.Errorf("%w: cannot tell which port sshd listens on, so the policy cannot be enforced", ErrLockout)
	// ErrStaleRevision marks a revision older than the confirmed one.
	ErrStaleRevision = errors.New("stale firewall revision")
	// ErrNotPending means no change of that revision awaits confirmation.
	ErrNotPending = errors.New("no pending change of this revision")
	// ErrExpired means the confirmation came too late and was rolled back.
	ErrExpired = errors.New("confirmation deadline passed")
	// ErrConfirmed means the revision to roll back is already confirmed.
	ErrConfirmed = errors.New("revision is already confirmed")
)

// Access is what the machine is using right now and a change must not cut.
type Access struct {
	HubAddrs []netip.Addr // the hubs the agent is connected to or knows
	SSHPorts []uint16     // the ports sshd listens on; empty when unknown
}

// Options configure a Manager. The zero value is ready for production.
type Options struct {
	StateDir       string
	RollbackBinary string // absolute path of warden-fw
	// NetworkNamespace, when set, is the namespace path the rollback unit
	// joins. Only tests need it.
	NetworkNamespace string
	// ExtraTrusted names interfaces to leave unfiltered besides loopback and
	// Docker's bridges, even one that carries a default route.
	ExtraTrusted []string
	// LocalAccess, when set, is consulted before a change: an enforced
	// specification that does not keep what it returns, or for which it
	// cannot tell the SSH port, is refused, as is an isolation that would cut
	// off a hub. An isolation keeps every SSH port it returns.
	LocalAccess func() Access
	Now         func() time.Time
	Logger      *slog.Logger
	// TimerStarted, when set, is told the unit (without its suffix) that
	// systemd has just created for a rollback, and how long it is needed.
	TimerStarted func(unit string, within time.Duration)
}

// unitName is the rollback timer and service of one revision.
func unitName(revision uint64) string {
	return "warden-fw-rollback-" + strconv.FormatUint(revision, 10)
}

// Manager owns the machine's Warden firewall.
type Manager struct {
	mu    sync.Mutex
	opts  Options
	store store
	k     kernel
	timer rollbackTimer
	now   func() time.Time
	log   *slog.Logger

	// observed buffers what Observations has not returned yet; reported holds
	// how much of each blocked flow's counter has already gone into it.
	observed map[observationKey]*wardenv1.TrafficObservation
	reported map[flowKey]reportedFlow

	overBudgetAt time.Time // when the ban limit was last reported
}

func newManager(opts Options, k kernel, timer rollbackTimer) (*Manager, error) {
	if opts.StateDir == "" {
		opts.StateDir = DefaultStateDir
	}
	st, err := newStore(opts.StateDir)
	if err != nil {
		return nil, err
	}
	m := &Manager{opts: opts, store: st, k: k, timer: timer, now: opts.Now, log: opts.Logger,
		observed: map[observationKey]*wardenv1.TrafficObservation{}, reported: map[flowKey]reportedFlow{}}
	if m.now == nil {
		m.now = time.Now
	}
	if m.log == nil {
		m.log = slog.New(slog.DiscardHandler)
	}
	return m, nil
}

func (m *Manager) lock(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	unlock, err := m.store.lock(ctx)
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	return func() { unlock(); m.mu.Unlock() }, nil
}

// Apply puts a specification in force and returns when it will be undone unless
// Confirm is called first. A change still awaiting confirmation is rolled back
// beforehand. Before confirming, the caller must have reached the hub over a
// connection opened after Apply returned: established ones prove nothing.
func (m *Manager) Apply(ctx context.Context, cmd *wardenv1.ApplyFirewall) (time.Time, error) {
	var none time.Time
	within := DefaultConfirmWithin
	if cmd.GetConfirmWithin() != nil {
		within = cmd.GetConfirmWithin().AsDuration()
	}
	if within < MinConfirmWithin || within > MaxConfirmWithin {
		return none, fmt.Errorf("%w: confirm_within %v is outside %v to %v", ErrInvalid, within, MinConfirmWithin, MaxConfirmWithin)
	}
	spec, err := plan.Validate(cmd.GetSpec())
	if err != nil {
		return none, err
	}
	if spec.Revision == observeRevision {
		return none, fmt.Errorf("%w: revision %d is reserved", ErrInvalid, spec.Revision)
	}
	if err := m.checkAccess(spec); err != nil {
		return none, err
	}
	if err := checkReachable(plan.Main(spec, plan.Env{}), spec); err != nil {
		return none, err
	}
	unlock, err := m.lock(ctx)
	if err != nil {
		return none, err
	}
	defer unlock()

	if exists, pending := m.pending(); exists {
		if _, err := m.restore(ctx); err != nil {
			return none, fmt.Errorf("roll back the pending change: %w", err)
		}
		m.stopTimer(ctx, pending.GetRevision())
	}
	confirmed, err := m.store.spec(fileConfirmed)
	if err != nil {
		// An unreadable file cannot say which revision it holds.
		m.log.Error("confirmed ruleset unreadable", "error", err)
	}
	if confirmed != nil {
		if cmd.Spec.Revision < confirmed.Revision {
			return none, fmt.Errorf("%w: %d is older than %d", ErrStaleRevision, cmd.Spec.Revision, confirmed.Revision)
		}
		if cmd.Spec.Revision == confirmed.Revision && !proto.Equal(cmd.Spec, confirmed) {
			return none, fmt.Errorf("%w: %d is confirmed with other content", ErrStaleRevision, confirmed.Revision)
		}
	}
	if err := m.timer.check(); err != nil {
		return none, fmt.Errorf("rollback timer is not usable: %w", err)
	}

	// The order matters: the record and the timer exist before the kernel
	// changes, so there is no moment with a new ruleset and no way back.
	deadline := m.now().Add(within)
	if err := m.store.write(fileDeadline, fmt.Append(nil, deadline.UnixNano())); err != nil {
		return none, err
	}
	if err := m.store.save(filePending, cmd.Spec); err != nil {
		return none, err
	}
	// Replacing the table empties the traffic sets.
	if err := m.collectLocked(ctx); err != nil {
		m.log.Warn("collect traffic", "error", err)
	}
	rev := cmd.Spec.Revision
	if err := m.timer.start(ctx, rev, within); err != nil {
		return none, errors.Join(fmt.Errorf("start rollback timer: %w", err), m.store.remove(filePending, fileDeadline))
	}
	if m.opts.TimerStarted != nil {
		m.opts.TimerStarted(unitName(rev), within)
	}
	if err := m.load(spec); err != nil {
		_, rerr := m.restore(context.WithoutCancel(ctx))
		m.stopTimer(ctx, rev)
		return none, errors.Join(fmt.Errorf("apply ruleset: %w", err), rerr)
	}
	m.log.Info("firewall applied, awaiting confirmation", "revision", rev, "enforce", spec.Enforce)
	return deadline, nil
}

// Confirm keeps the pending change. Repeating it for the confirmed revision succeeds.
func (m *Manager) Confirm(ctx context.Context, revision uint64) error {
	unlock, err := m.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()

	confirmed, _ := m.store.spec(fileConfirmed)
	exists, pending := m.pending()
	if !exists {
		if confirmed.GetRevision() == revision && revision != 0 {
			m.stopTimer(ctx, revision)
			return nil
		}
		return fmt.Errorf("%w: %d", ErrNotPending, revision)
	}
	if pending.GetRevision() != revision {
		return fmt.Errorf("%w: %d", ErrNotPending, revision)
	}
	if deadline, err := m.store.deadline(); err != nil || m.now().After(deadline) {
		_, rerr := m.restore(ctx)
		m.stopTimer(ctx, revision)
		return errors.Join(ErrExpired, rerr)
	}
	present, applied, err := m.k.mainState()
	if err != nil {
		return fmt.Errorf("read ruleset in force: %w", err)
	}
	if !present || applied != revision {
		_, rerr := m.restore(ctx)
		m.stopTimer(ctx, revision)
		return errors.Join(fmt.Errorf("%w: revision %d is not in force", ErrNotPending, revision), rerr)
	}
	// Promote first, stop the timer after: the timer finding nothing pending is
	// harmless, a pending change without a timer is not.
	if confirmed != nil {
		if err := m.store.save(filePrevious, confirmed); err != nil {
			return err
		}
	}
	if err := m.store.rename(filePending, fileConfirmed); err != nil {
		return err
	}
	m.stopTimer(ctx, revision)
	if err := m.store.remove(fileDeadline); err != nil {
		m.log.Warn("leftover deadline file", "error", err)
	}
	// Keep the last usable one: the emergency ruleset is built from it.
	if len(pending.Protected.GetAdminCidrs()) > 0 && pending.Protected.GetSshPort() != 0 {
		if err := m.store.save(fileProtected, pending.Protected); err != nil {
			return err
		}
	}
	if err := m.dropExemptBans(); err != nil {
		m.log.Warn("forget exempt bans", "error", err)
	}
	m.log.Info("firewall confirmed", "revision", revision)
	return nil
}

// lockPatience is how long a rollback waits for the state lock.
const lockPatience = 20 * time.Second

// Rollback undoes the pending change of this revision. It succeeds when there
// is nothing to undo and returns ErrConfirmed when it is too late.
func (m *Manager) Rollback(ctx context.Context, revision uint64) error {
	// Undoing an unconfirmed ruleset matters more than the lock: if its holder
	// is stuck, go ahead without it.
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	wait, cancel := context.WithTimeout(ctx, lockPatience)
	defer cancel()
	unlock, err := m.store.lock(wait)
	switch {
	case err == nil:
		defer unlock()
	case ctx.Err() != nil:
		return err
	default:
		m.log.Error("rolling back without the state lock", "error", err)
	}

	exists, pending := m.pending()
	if !exists {
		if c, _ := m.store.spec(fileConfirmed); c.GetRevision() == revision && revision != 0 {
			return fmt.Errorf("%w: %d", ErrConfirmed, revision)
		}
		return nil
	}
	if pending != nil && pending.Revision != revision {
		return nil
	}
	if _, err := m.restore(ctx); err != nil {
		return err
	}
	m.stopTimer(ctx, revision)
	m.log.Warn("firewall rolled back", "revision", revision)
	return nil
}

// pending reports whether a change awaits confirmation. The specification is
// nil when its file cannot be read, which still counts as pending.
func (m *Manager) pending() (bool, *wardenv1.FirewallSpec) {
	s, err := m.store.spec(filePending)
	if err != nil {
		return true, nil
	}
	return s != nil, s
}

func (m *Manager) stopTimer(ctx context.Context, revision uint64) {
	if err := m.timer.stop(context.WithoutCancel(ctx), revision); err != nil {
		m.log.Warn("stop rollback timer", "revision", revision, "error", err)
	}
}

// Source says which ruleset restore put in force.
type Source string

// Sources of a restored ruleset, from best to worst.
const (
	SourceConfirmed Source = "confirmed"
	SourcePrevious  Source = "previous"
	SourceEmergency Source = "emergency"
	// SourceObserve means no policy was ever confirmed: traffic is recorded
	// and nothing is dropped.
	SourceObserve Source = "observe"
	SourceNone    Source = "none" // table inet warden was removed
)

// observeRevision stamps the ruleset a server has before its first policy. No
// policy may use it, and it is never reported as one.
const observeRevision = math.MaxUint64

// observeOnly watches traffic from the day a server is added. In observe mode
// no rule drops anything, a ban included.
func observeOnly() *plan.Spec { return &plan.Spec{Revision: observeRevision} }

// restore loads the best confirmed ruleset, or the observing one when there
// never was a policy, and discards the pending one. When a policy exists and
// none can be loaded the table is removed: an open server is recoverable, a
// locked one is not.
func (m *Manager) restore(ctx context.Context) (Source, error) {
	source, err := m.loadConfirmed()
	if err != nil {
		return SourceNone, err
	}
	return source, m.store.remove(filePending, fileDeadline)
}

func (m *Manager) loadConfirmed() (Source, error) {
	found := false
	for _, c := range []struct {
		file   string
		source Source
	}{{fileConfirmed, SourceConfirmed}, {filePrevious, SourcePrevious}} {
		raw, err := m.store.spec(c.file)
		if raw == nil && err == nil {
			continue
		}
		found = true
		var spec *plan.Spec
		if err == nil {
			spec, err = plan.Validate(raw)
		}
		if err == nil {
			err = m.load(spec)
		}
		if err == nil {
			return c.source, nil
		}
		m.log.Error("cannot load ruleset", "file", c.file, "error", err)
	}
	if found {
		spec, err := m.emergency()
		if err == nil {
			err = m.load(spec)
		}
		if err == nil {
			return SourceEmergency, nil
		}
		m.log.Error("cannot load emergency ruleset", "error", err)
	}
	if !found && !m.observingOff() {
		m.noteConntrack()
		err := m.load(observeOnly())
		if err == nil {
			return SourceObserve, nil
		}
		m.log.Error("cannot load the observing ruleset", "error", err)
	}
	if err := m.k.replaceMain(nil); err != nil {
		return SourceNone, fmt.Errorf("remove ruleset: %w", err)
	}
	return SourceNone, nil
}

// Values of fileConntrack.
const (
	conntrackIdle = "idle"
	conntrackUsed = "used"
)

// noteConntrack records, the first time only, whether connections were already
// tracked before the observing ruleset asked for it.
func (m *Manager) noteConntrack() {
	if len(m.store.names(fileConntrack)) > 0 {
		return
	}
	state := conntrackUsed
	if count, _, ok := m.k.conntrackUsage(); !ok || count == 0 {
		state = conntrackIdle
	}
	if err := m.store.saveNames(fileConntrack, []string{state}); err != nil {
		m.log.Warn("record the use of connection tracking", "error", err)
	}
}

func (m *Manager) observingOff() bool { return len(m.store.names(fileObserveOff)) > 0 }

// Conntrack reports how full the kernel's connection tracking table is.
func (m *Manager) Conntrack() (count, limit uint64, ok bool) { return m.k.conntrackUsage() }

// StopObserving removes the observing ruleset, for good, when it is what
// brought connection tracking to this machine: a full tracking table drops
// packets, and watching is not worth that. It reports whether it removed it,
// and never touches a policy.
func (m *Manager) StopObserving(ctx context.Context) (bool, error) {
	unlock, err := m.lock(ctx)
	if err != nil {
		return false, err
	}
	defer unlock()
	present, rev, err := m.k.mainState()
	if err != nil {
		return false, fmt.Errorf("read ruleset in force: %w", err)
	}
	if exists, _ := m.pending(); exists || !present || rev != observeRevision ||
		!slices.Equal(m.store.names(fileConntrack), []string{conntrackIdle}) {
		return false, nil
	}
	// Recorded first, so that no repair loads it again.
	if err := m.store.saveNames(fileObserveOff, []string{"conntrack"}); err != nil {
		return false, err
	}
	if err := m.k.replaceMain(nil); err != nil {
		return false, fmt.Errorf("remove the observing ruleset: %w", err)
	}
	m.log.Warn("stopped observing: the connection tracking table is nearly full")
	return true, nil
}

// emergencyRevision is stamped on the emergency ruleset; no specification has it.
const emergencyRevision = 0

// emergency keeps the protected access and the web ports open and nothing else.
func (m *Manager) emergency() (*plan.Spec, error) {
	p := &wardenv1.ProtectedAccess{}
	found, err := m.store.load(fileProtected, p)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("no stored protected access: %w", fs.ErrNotExist)
	}
	spec, err := plan.Validate(&wardenv1.FirewallSpec{
		Revision:  1,
		Mode:      wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE,
		Protected: p,
		Rules: []*wardenv1.FirewallRule{{
			Id: "emergency-web", Path: wardenv1.PathKind_PATH_KIND_IP, Protocol: wardenv1.Protocol_PROTOCOL_TCP,
			Ports:       []*wardenv1.PortRange{{First: 80, Last: 80}, {First: 443, Last: 443}},
			SourceCidrs: []string{"0.0.0.0/0", "::/0"},
		}},
	})
	if spec != nil {
		spec.Revision = emergencyRevision
	}
	return spec, err
}

// load renders a specification with the current bans and interfaces and applies it.
func (m *Manager) load(spec *plan.Spec) error {
	bans, err := m.loadBans()
	if err != nil {
		// Rules without bans are better than no rules.
		m.log.Error("cannot read bans", "error", err)
	}
	trusted, uplinks := m.interfaces()
	t := plan.Main(spec, plan.Env{
		Trusted: trusted,
		Uplinks: uplinks,
		Bans:    bans.planBans(m.exempt(spec)),
		Now:     m.now(),
	})
	if err := m.k.replaceMain(&t); err != nil {
		return err
	}
	clear(m.reported) // the counters started again
	return nil
}

// inForce returns the specification the kernel holds, if it can be told.
func (m *Manager) inForce() *plan.Spec {
	present, rev, err := m.k.mainState()
	if err != nil || !present {
		return nil
	}
	if rev == observeRevision {
		return observeOnly()
	}
	if rev == emergencyRevision {
		spec, err := m.emergency()
		if err != nil {
			return nil
		}
		return spec
	}
	for _, file := range []string{filePending, fileConfirmed, filePrevious} {
		raw, err := m.store.spec(file)
		if err != nil || raw.GetRevision() != rev {
			continue
		}
		if spec, err := plan.Validate(raw); err == nil {
			return spec
		}
	}
	return nil
}

func (m *Manager) checkAccess(spec *plan.Spec) error {
	if m.opts.LocalAccess == nil || !spec.Enforce {
		return nil
	}
	a := m.opts.LocalAccess()
	for _, hub := range a.HubAddrs {
		if !contains(spec.Protected.Hubs, hub) {
			return fmt.Errorf("%w: hub %v is not protected", ErrLockout, hub)
		}
	}
	if len(a.SSHPorts) == 0 {
		return ErrSSHPortUnknown
	}
	if !slices.Contains(a.SSHPorts, spec.Protected.SSHPort) {
		return fmt.Errorf("%w: sshd does not listen on port %d", ErrLockout, spec.Protected.SSHPort)
	}
	return nil
}

// checkReachable reads the compiled rules to see that each admin range can open
// a new SSH connection under them. A confirmation cannot show this: the agent
// reaches the hub outbound, and the replies to that pass as established
// whatever the rules say about new inbound connections.
func checkReachable(t plan.Table, spec *plan.Spec) error {
	if !spec.Enforce {
		return nil
	}
	for _, admin := range spec.Protected.Admins {
		if !plan.AcceptsNew(t, admin, spec.Protected.SSHPort) {
			return fmt.Errorf("%w: the compiled rules would refuse new SSH connections from %v", ErrLockout, admin)
		}
	}
	return nil
}

func contains(prefixes []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(a) })
}
