package ha

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// PrimaryState is what the standby believes about the primary.
type PrimaryState string

// States. Only PrimaryDead offers a takeover; nothing starts one by itself.
const (
	PrimaryUp     PrimaryState = "up"
	PrimarySilent PrimaryState = "silent" // the standby lost it; agents are asked
	PrimaryDead   PrimaryState = "dead"   // most agents lost it too
)

// Observation is one agent's answer.
type Observation struct {
	ServerID    string
	SeesPrimary bool
}

// Detector is the failure detector's state. It does no I/O.
type Detector struct {
	SilentAfter time.Duration
	LastContact time.Time
	State       PrimaryState
}

// NewDetector assumes the primary was up at now.
func NewDetector(now time.Time, silentAfter time.Duration) Detector {
	if silentAfter <= 0 {
		silentAfter = time.Minute
	}
	return Detector{SilentAfter: silentAfter, LastContact: now, State: PrimaryUp}
}

// Contact records that the standby reached the primary.
func (d Detector) Contact(now time.Time) Detector {
	d.LastContact, d.State = now, PrimaryUp
	return d
}

// Tick marks a primary silent once it has not been reached for long enough.
func (d Detector) Tick(now time.Time) Detector {
	if d.State == PrimaryUp && now.Sub(d.LastContact) >= d.SilentAfter {
		d.State = PrimarySilent
	}
	return d
}

// Poll weighs the agents' answers. The primary is dead only when more than
// half of all enrolled agents say they do not see it; an agent that does not
// answer counts for neither side, so a cut-off standby concludes nothing.
func (d Detector) Poll(enrolled int, answers []Observation) Detector {
	if d.State == PrimaryUp {
		return d
	}
	seen := map[string]bool{}
	for _, a := range answers {
		if a.ServerID != "" {
			seen[a.ServerID] = seen[a.ServerID] || a.SeesPrimary
		}
	}
	lost := 0
	for _, sees := range seen {
		if !sees {
			lost++
		}
	}
	d.State = PrimarySilent
	if enrolled > 0 && len(seen) <= enrolled && 2*lost > enrolled {
		d.State = PrimaryDead
	}
	return d
}

// AgentPoller asks the agents connected to the standby whether they still see
// the primary. enrolled is the number of agents there are, answering or not.
type AgentPoller interface {
	PollPrimary(ctx context.Context) (enrolled int, answers []Observation, err error)
}

// WatchOptions configures a Watcher. Zero fields take the defaults.
type WatchOptions struct {
	Contact     func(context.Context) error // reaches the primary
	Agents      AgentPoller
	SilentAfter time.Duration // 1 minute
	Interval    time.Duration // 10 seconds
	Now         func() time.Time
	Logger      *slog.Logger
	OnChange    func(PrimaryState) // raise the alert here
}

// Watcher drives a Detector.
type Watcher struct {
	o  WatchOptions
	mu sync.Mutex
	d  Detector
}

// NewWatcher returns a watcher that starts by assuming the primary is up.
func NewWatcher(o WatchOptions) *Watcher {
	if o.Interval <= 0 {
		o.Interval = 10 * time.Second
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	return &Watcher{o: o, d: NewDetector(o.Now(), o.SilentAfter)}
}

// Step looks at the primary once. Calls must not overlap.
func (w *Watcher) Step(ctx context.Context) {
	before := w.State()
	d := w.detector()
	cctx, cancel := context.WithTimeout(ctx, w.o.Interval)
	err := w.o.Contact(cctx)
	cancel()
	if err == nil {
		d = d.Contact(w.o.Now())
	} else if d = d.Tick(w.o.Now()); d.State != PrimaryUp {
		pctx, cancel := context.WithTimeout(ctx, w.o.Interval)
		enrolled, answers, err := w.o.Agents.PollPrimary(pctx)
		cancel()
		if err != nil {
			w.o.Logger.Warn("agents not asked about the primary", "error", err)
			answers = nil
		}
		d = d.Poll(enrolled, answers)
	}
	if ctx.Err() != nil {
		return
	}
	w.mu.Lock()
	w.d = d
	w.mu.Unlock()
	if d.State != before && w.o.OnChange != nil {
		w.o.OnChange(d.State)
	}
}

func (w *Watcher) detector() Detector {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.d
}

// State returns the current belief.
func (w *Watcher) State() PrimaryState { return w.detector().State }

// Run steps until ctx ends.
func (w *Watcher) Run(ctx context.Context) {
	every(ctx, w.o.Interval, func() { w.Step(ctx) })
}
