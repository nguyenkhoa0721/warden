package detect

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	wardenv1 "warden/gen/warden/v1"
)

const (
	maxIncidentServers = 1000
	maxTimeline        = 200
	maxPendingSignals  = 10
	maxActions         = 8
	maxScore           = 1000
)

// Entry is one line of an incident's timeline. Repeats of the same rule and
// subject are counted, not listed.
type Entry struct {
	At       time.Time
	LastAt   time.Time
	RuleID   string
	Severity wardenv1.Severity
	Score    int
	Subject  string
	SameAs   string // entries sharing it are scored once
	Title    string
	EventID  string // the first event
	Count    int
}

// Incident groups what happened on one server within Window.
type Incident struct {
	ID               string
	ServerID         string
	Title            string
	Severity         string // "low", "high" or "critical"
	Score            int
	Freeze           bool
	OpenedAt         time.Time
	UpdatedAt        time.Time
	Timeline         []Entry
	SuggestedActions []Action
}

// Correlator keeps the open incident of each server. It is safe for concurrent
// use. It holds no history: the hub stores what Add returns.
type Correlator struct {
	mu      sync.Mutex
	open    *lru[*Incident]
	pending *lru[[]Finding] // score-only signals waiting for an incident
}

// NewCorrelator returns an empty correlator.
func NewCorrelator() *Correlator {
	return &Correlator{open: newLRU[*Incident](maxIncidentServers), pending: newLRU[[]Finding](maxIncidentServers)}
}

// within reports whether a moment belongs with a span of time.
func within(at, from, to time.Time) bool {
	return !at.Before(from.Add(-Window)) && !at.After(to.Add(Window))
}

// Add files a finding. It returns the incident it changed, and false when the
// finding only raises the score of an incident that does not exist yet.
func (c *Correlator) Add(f Finding) (Incident, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	inc, _ := c.open.get(f.ServerID)
	if inc != nil && !within(f.At, inc.OpenedAt, inc.UpdatedAt) {
		inc = nil
	}
	if inc == nil {
		if f.ScoreOnly {
			waiting, _ := c.pending.get(f.ServerID)
			if len(waiting) >= maxPendingSignals {
				waiting = waiting[1:]
			}
			c.pending.put(f.ServerID, append(waiting, f))
			return Incident{}, false
		}
		sum := sha256.Sum256(fmt.Appendf(nil, "%q %q %q %d", f.ServerID, f.EventID, f.RuleID, f.At.UnixNano()))
		inc = &Incident{ID: "inc_" + hex.EncodeToString(sum[:8]), ServerID: f.ServerID, OpenedAt: f.At, UpdatedAt: f.At}
		c.open.put(f.ServerID, inc)
		waiting, _ := c.pending.get(f.ServerID)
		c.pending.delete(f.ServerID)
		for _, w := range waiting {
			if within(w.At, f.At, f.At) {
				inc.add(w)
			}
		}
	}
	inc.add(f)
	inc.summarise()
	return inc.clone(), true
}

// Close ends an incident, so that the next finding opens a new one.
func (c *Correlator) Close(serverID, incidentID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if inc, ok := c.open.get(serverID); ok && inc.ID == incidentID {
		c.open.delete(serverID)
	}
}

// Restore reloads a stored open incident after a restart.
func (c *Correlator) Restore(inc Incident) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cp := inc.clone()
	c.open.put(cp.ServerID, &cp)
}

func (i *Incident) clone() Incident {
	out := *i
	out.Timeline = slices.Clone(i.Timeline)
	out.SuggestedActions = slices.Clone(i.SuggestedActions)
	for n := range out.SuggestedActions {
		out.SuggestedActions[n].Params = maps.Clone(out.SuggestedActions[n].Params)
	}
	return out
}

func (i *Incident) add(f Finding) {
	if f.At.Before(i.OpenedAt) {
		i.OpenedAt = f.At
	}
	if f.At.After(i.UpdatedAt) {
		i.UpdatedAt = f.At
	}
	i.Freeze = i.Freeze || f.Freeze
	for _, a := range f.Actions {
		same := func(b Action) bool { return b.Action == a.Action && fmt.Sprint(b.Params) == fmt.Sprint(a.Params) }
		if len(i.SuggestedActions) < maxActions && !slices.ContainsFunc(i.SuggestedActions, same) {
			i.SuggestedActions = append(i.SuggestedActions, a)
		}
	}
	// Package changes are one entry whatever they touched.
	subject := f.Subject
	if f.Package {
		subject = "packages"
	}
	for n := range i.Timeline {
		e := &i.Timeline[n]
		if e.RuleID == f.RuleID && e.Subject == subject {
			e.Count++
			if f.At.After(e.LastAt) {
				e.LastAt = f.At
			}
			if f.Severity > e.Severity {
				e.Severity, e.Title = f.Severity, f.Title
			}
			e.Score = max(e.Score, f.Score)
			return
		}
	}
	entry := Entry{
		At: f.At, LastAt: f.At, RuleID: f.RuleID, Severity: f.Severity, Score: f.Score,
		Subject: subject, SameAs: f.SameAs, Title: f.Title, EventID: f.EventID, Count: 1,
	}
	if len(i.Timeline) < maxTimeline {
		i.Timeline = append(i.Timeline, entry)
		return
	}
	// A flood of minor entries must not push out what matters.
	weakest := 0
	for n, e := range i.Timeline {
		if e.Severity < i.Timeline[weakest].Severity {
			weakest = n
		}
	}
	if f.Severity > i.Timeline[weakest].Severity {
		i.Timeline[weakest] = entry
	}
}

func (i *Incident) summarise() {
	slices.SortStableFunc(i.Timeline, func(a, b Entry) int { return a.At.Compare(b.At) })
	score, worst := 0, 0
	same := map[string]int{}
	for n, e := range i.Timeline {
		if e.SameAs == "" {
			score += e.Score
		} else {
			score += max(0, e.Score-same[e.SameAs])
			same[e.SameAs] = max(same[e.SameAs], e.Score)
		}
		if e.Severity > i.Timeline[worst].Severity {
			worst = n
		}
	}
	i.Score = min(score, maxScore)
	switch i.Timeline[worst].Severity {
	case critical:
		i.Severity = "critical"
	case high:
		i.Severity = "high"
	default:
		i.Severity = "low"
	}
	i.Title = i.Timeline[worst].Title
	if others := len(i.Timeline) - 1; others > 0 {
		i.Title += " (and " + plural(others, "other signal") + ")"
	}
}
