package cloudflare

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"
)

const underAttack = "under_attack"

// Bounds of a defence period.
const (
	MinDefense = time.Minute
	MaxDefense = 7 * 24 * time.Hour
	maxZones   = 50
)

// Zones reads and sets security levels; *Client implements it.
type Zones interface {
	SecurityLevel(ctx context.Context, zoneID string) (string, error)
	SetSecurityLevel(ctx context.Context, zoneID, level string) error
}

// ZoneState is a zone that Warden will put back.
type ZoneState struct {
	ZoneID    string    `json:"zone_id"`
	Previous  string    `json:"previous"`
	Until     time.Time `json:"until"`
	LastError string    `json:"last_error,omitempty"`
}

// UnderAttack raises zones to "Under Attack" and restores them afterwards. The
// level to return to is written to disk before the zone is changed, so a
// restart restores it too.
type UnderAttack struct {
	zones  Zones
	path   string
	now    func() time.Time
	logger *slog.Logger

	mu    sync.Mutex
	state map[string]ZoneState
}

// NewUnderAttack loads what is pending from path. now and logger may be nil.
func NewUnderAttack(zones Zones, path string, now func() time.Time, logger *slog.Logger) (*UnderAttack, error) {
	if now == nil {
		now = time.Now
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	u := &UnderAttack{zones: zones, path: path, now: now, logger: logger, state: map[string]ZoneState{}}
	if err := readFile(path, &u.state); err != nil {
		return nil, fmt.Errorf("cloudflare: read defence state: %w", err)
	}
	if u.state == nil {
		u.state = map[string]ZoneState{}
	}
	return u, nil
}

// Enable raises the zones for d. A zone already raised keeps the level it had
// before the first time and takes the new deadline. Zones are independent;
// the errors of those that failed are joined.
func (u *UnderAttack) Enable(ctx context.Context, zoneIDs []string, d time.Duration) error {
	if d < MinDefense || d > MaxDefense {
		return errors.New("cloudflare: duration must be between a minute and a week")
	}
	if len(zoneIDs) == 0 || len(zoneIDs) > maxZones {
		return errors.New("cloudflare: choose between 1 and 50 zones")
	}
	for _, id := range zoneIDs {
		if !zonePattern.MatchString(id) {
			return errors.New("cloudflare: invalid zone ID")
		}
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	var errs []error
	for _, id := range zoneIDs {
		errs = append(errs, u.enable(ctx, id, u.now().Add(d)))
	}
	return errors.Join(errs...)
}

func (u *UnderAttack) enable(ctx context.Context, id string, until time.Time) error {
	old, pending := u.state[id]
	s := old
	if !pending {
		if len(u.state) >= maxZones {
			return errors.New("cloudflare: too many zones are raised")
		}
		level, err := u.zones.SecurityLevel(ctx, id)
		if err != nil {
			return err
		}
		s = ZoneState{ZoneID: id, Previous: level}
	}
	s.Until, s.LastError = until, ""
	u.state[id] = s
	if err := writeFile(u.path, u.state); err != nil {
		if pending {
			u.state[id] = old
		} else {
			delete(u.state, id)
		}
		return fmt.Errorf("cloudflare: store defence state: %w", err)
	}
	// If this fails the change may still have happened, so the record stays and
	// the deadline restores the previous level.
	return u.zones.SetSecurityLevel(ctx, id, underAttack)
}

// Disable restores the zones now.
func (u *UnderAttack) Disable(ctx context.Context, zoneIDs []string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	var errs []error
	for _, id := range zoneIDs {
		s, ok := u.state[id]
		if !ok {
			continue
		}
		s.Until = u.now()
		u.state[id] = s
		errs = append(errs, u.restore(ctx, s))
	}
	return errors.Join(errs...)
}

// Sweep restores every zone whose time is up. Those that fail stay pending.
func (u *UnderAttack) Sweep(ctx context.Context) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	var errs []error
	for _, id := range slices.Sorted(maps.Keys(u.state)) {
		if s := u.state[id]; !u.now().Before(s.Until) {
			errs = append(errs, u.restore(ctx, s))
		}
	}
	return errors.Join(errs...)
}

// restore puts a zone back unless someone changed its level meanwhile.
func (u *UnderAttack) restore(ctx context.Context, s ZoneState) error {
	current, err := u.zones.SecurityLevel(ctx, s.ZoneID)
	if err == nil && current == underAttack && s.Previous != underAttack {
		err = u.zones.SetSecurityLevel(ctx, s.ZoneID, s.Previous)
	}
	if err != nil {
		s.LastError = err.Error()
		u.state[s.ZoneID] = s
	} else {
		delete(u.state, s.ZoneID)
	}
	return errors.Join(err, writeFile(u.path, u.state))
}

// Active returns the raised zones ordered by ID.
func (u *UnderAttack) Active() []ZoneState {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]ZoneState, 0, len(u.state))
	for _, id := range slices.Sorted(maps.Keys(u.state)) {
		out = append(out, u.state[id])
	}
	return out
}

// Run sweeps at once, which catches deadlines passed while the hub was down,
// and then every interval until ctx ends.
func (u *UnderAttack) Run(ctx context.Context, interval time.Duration) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		if err := u.Sweep(ctx); err != nil && ctx.Err() == nil {
			u.logger.Error("security level not restored", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
