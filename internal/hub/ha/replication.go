package ha

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// Replica says how new the replicated data is; *Litestream implements it.
type Replica interface {
	Newest(ctx context.Context) (time.Time, error)
}

// Replication is the health of replication as the readiness page shows it.
type Replication struct {
	LastAt time.Time     // newest data known to be in the replica
	Lag    time.Duration // its age
	Behind bool          // older than the threshold, or Foreign
	// Foreign means something else writes to this replica path, which makes
	// restores fail or mix the two databases.
	Foreign bool
	Error   string // why the last look failed
}

// divergence is implemented by replicas that can tell a second writer apart,
// as *Litestream does.
type divergence interface {
	Diverged(ctx context.Context) (bool, error)
}

// LagOptions configures a LagMonitor. Zero fields take the defaults.
type LagOptions struct {
	Replica Replica
	// Beacon writes something small to core.db, for example a setting. Without
	// it an idle hub looks like stalled replication.
	Beacon    func(context.Context) error
	Threshold time.Duration // 5 minutes
	Interval  time.Duration // 30 seconds
	Now       func() time.Time
	Logger    *slog.Logger
	OnChange  func(Replication) // when Behind changes
}

// LagMonitor watches the primary's replication.
type LagMonitor struct {
	o     LagOptions
	since time.Time

	mu       sync.Mutex
	status   Replication
	diverged int // consecutive checks that saw a later transaction
}

// NewLagMonitor returns a monitor.
func NewLagMonitor(o LagOptions) *LagMonitor {
	if o.Threshold <= 0 {
		o.Threshold = 5 * time.Minute
	}
	if o.Interval <= 0 {
		o.Interval = 30 * time.Second
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	return &LagMonitor{o: o, since: o.Now()}
}

// Check writes the beacon and reads the replica once.
func (m *LagMonitor) Check(ctx context.Context) Replication {
	if m.o.Beacon != nil {
		if err := m.o.Beacon(ctx); err != nil {
			m.o.Logger.Warn("replication beacon not written", "error", err)
		}
	}
	at, err := m.o.Replica.Newest(ctx)
	ahead, known := false, false
	if d, ok := m.o.Replica.(divergence); ok && err == nil {
		var derr error
		if ahead, derr = d.Diverged(ctx); derr != nil {
			m.o.Logger.Warn("replica writer not checked", "error", derr)
		} else {
			known = true
		}
	}
	m.mu.Lock()
	s := m.status
	s.Error = ""
	if err != nil {
		s.Error = err.Error()
	} else {
		s.LastAt = at
	}
	from := s.LastAt
	if from.IsZero() {
		from = m.since
	}
	s.Lag = max(0, m.o.Now().Sub(from))
	was := s.Behind
	// Twice in a row: once happens while Litestream starts on a restored
	// database. A check that could not look changes nothing.
	switch {
	case known && ahead:
		m.diverged++
	case known:
		m.diverged = 0
	}
	s.Foreign = m.diverged >= 2
	if s.Foreign {
		s.Error = "another writer is using this replica path"
	}
	s.Behind = s.Foreign || s.Lag > m.o.Threshold
	m.status = s
	m.mu.Unlock()
	if was != s.Behind && m.o.OnChange != nil {
		m.o.OnChange(s)
	}
	return s
}

// Status returns the result of the last check.
func (m *LagMonitor) Status() Replication {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}

// Run checks until ctx ends.
func (m *LagMonitor) Run(ctx context.Context) {
	every(ctx, m.o.Interval, func() { m.Check(ctx) })
}
