package ha

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
)

// Role is what this hub may do.
type Role string

// Roles. Only the primary issues commands.
const (
	RolePrimary    Role = "primary"
	RoleStandby    Role = "standby"
	RoleTakingOver Role = "taking_over"
	RoleDemoted    Role = "demoted" // was primary, saw a higher term, read-only
)

// Errors of a takeover.
var (
	ErrNotStandby = errors.New("ha: only a standby can take over")
	ErrNoApproval = errors.New("ha: a takeover needs a person's approval")
	ErrSuperseded = errors.New("ha: another hub holds a higher term")
)

// State is the leadership state. Its methods do no I/O.
type State struct {
	Role   Role   `json:"role"`
	Term   uint64 `json:"term"` // highest term seen
	Holder string `json:"holder"`
}

// Observe takes in a term seen anywhere. A primary that sees a higher term
// held by another hub demotes itself; no observation ever promotes.
func (s State) Observe(self string, term uint64, holder string) (next State, demoted bool) {
	if term <= s.Term {
		return s, false
	}
	s.Term, s.Holder = term, holder
	if holder != self && (s.Role == RolePrimary || s.Role == RoleTakingOver) {
		s.Role = RoleDemoted
		return s, true
	}
	return s, false
}

// Begin starts a takeover a person approved.
func (s State) Begin(approvedBy string) (State, error) {
	if approvedBy == "" {
		return s, ErrNoApproval
	}
	if s.Role != RoleStandby && s.Role != RoleDemoted {
		return s, ErrNotStandby
	}
	s.Role = RoleTakingOver
	return s, nil
}

// Complete makes this hub primary with the next term. It fails when a higher
// term appeared since Begin.
func (s State) Complete(self string) (State, error) {
	if s.Role != RoleTakingOver {
		return s, ErrSuperseded
	}
	s.Role, s.Term, s.Holder = RolePrimary, s.Term+1, self
	return s, nil
}

// TermStore holds the term inside core.db; *store.Store implements it.
type TermStore interface {
	Term(ctx context.Context) (uint64, string, error)
	AdvanceTerm(ctx context.Context, term uint64, hubID string) error
}

// Promoter turns the standby's copy into the live database.
type Promoter interface {
	// Promote installs the newest verified copy (Standby.Install), opens the
	// store on it, and raises the command sequence floor.
	Promote(ctx context.Context) (TermStore, error)
	// Abandon undoes Promote: close the store and resume restoring.
	Abandon(ctx context.Context)
}

// ControllerOptions configures a Controller.
type ControllerOptions struct {
	Self      string // this hub's ID
	StatePath string // outside the data directory, which restores overwrite
	Initial   Role   // used when there is no state file: primary or standby
	Promoter  Promoter
	// OnDemote makes the hub read-only and stops replication.
	OnDemote func(context.Context, State)
	Logger   *slog.Logger
}

// Controller keeps the leadership state across restarts.
type Controller struct {
	o  ControllerOptions
	mu sync.Mutex
	s  State
}

// NewController loads the state.
func NewController(o ControllerOptions) (*Controller, error) {
	if o.Self == "" || o.StatePath == "" || (o.Initial != RolePrimary && o.Initial != RoleStandby) {
		return nil, errors.New("ha: hub ID, state path and initial role are required")
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	c := &Controller{o: o, s: State{Role: o.Initial}}
	f, err := os.Open(o.StatePath)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, fmt.Errorf("ha: open state: %w", err)
	}
	defer f.Close()
	// An unreadable file must not turn a demoted hub back into a primary.
	if err := json.NewDecoder(io.LimitReader(f, 64<<10)).Decode(&c.s); err != nil {
		return nil, fmt.Errorf("ha: read state: %w", err)
	}
	switch c.s.Role {
	case RolePrimary, RoleStandby, RoleDemoted:
	case RoleTakingOver: // interrupted; the person has to ask again
		c.s.Role = RoleStandby
	default:
		return nil, errors.New("ha: state holds an unknown role")
	}
	return c, nil
}

func (c *Controller) save(s State) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := writeFile(c.o.StatePath, b); err != nil {
		return fmt.Errorf("ha: store state: %w", err)
	}
	return nil
}

// State returns the current state.
func (c *Controller) State() State {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.s
}

// Observe takes in a term reported by an agent, the other hub or the database.
func (c *Controller) Observe(ctx context.Context, term uint64, holder string) error {
	c.mu.Lock()
	next, demoted := c.s.Observe(c.o.Self, term, holder)
	if next == c.s {
		c.mu.Unlock()
		return nil
	}
	c.s = next // in force even if it cannot be written
	err := c.save(next)
	c.mu.Unlock()
	if demoted {
		c.o.Logger.Warn("hub demoted itself", "term", term, "holder", holder)
		if c.o.OnDemote != nil {
			c.o.OnDemote(ctx, next)
		}
	}
	return err
}

// TakeOver makes a standby primary. approvedBy is the owner whose passkey
// approved hub.takeover; the caller verified it. Nothing else calls this.
func (c *Controller) TakeOver(ctx context.Context, approvedBy string) error {
	if c.o.Promoter == nil {
		return errors.New("ha: this hub has no standby copy to promote")
	}
	c.mu.Lock()
	before := c.s
	next, err := c.s.Begin(approvedBy)
	if err == nil {
		c.s = next
	}
	c.mu.Unlock()
	if err != nil {
		return err
	}
	abandon := func(err error) error {
		c.mu.Lock()
		if c.s.Role == RoleTakingOver {
			c.s.Role = before.Role
		}
		c.mu.Unlock()
		return err
	}
	ts, err := c.o.Promoter.Promote(ctx)
	if err != nil {
		return abandon(fmt.Errorf("ha: promote copy: %w", err))
	}
	drop := func(err error) error {
		c.o.Promoter.Abandon(ctx)
		return abandon(err)
	}
	term, holder, err := ts.Term(ctx)
	if err != nil {
		return drop(fmt.Errorf("ha: read term: %w", err))
	}
	done, err := c.commit(ctx, ts, term, holder, before)
	if err != nil {
		c.o.Promoter.Abandon(ctx) // outside the lock: it may call back
		return fmt.Errorf("ha: take over: %w", err)
	}
	c.o.Logger.Info("hub took over", "term", done.Term, "approved_by", approvedBy)
	return nil
}

// commit writes the new term and makes this hub primary.
func (c *Controller) commit(ctx context.Context, ts TermStore, term uint64, holder string, before State) (State, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.s
	if term > s.Term {
		// The copy knows a newer term than was seen; the new one must exceed it.
		s.Term, s.Holder = term, holder
	}
	done, err := s.Complete(c.o.Self)
	if err == nil {
		err = ts.AdvanceTerm(ctx, done.Term, c.o.Self)
	}
	if err == nil {
		err = c.save(done)
	}
	if err != nil {
		if c.s.Role == RoleTakingOver {
			c.s.Role = before.Role
		}
		return State{}, err
	}
	c.s = done
	return done, nil
}
