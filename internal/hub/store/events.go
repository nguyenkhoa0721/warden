package store

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/core"
)

const (
	maxEventBatch = 1000
	clockSlack    = 5 * time.Minute
)

// Event is something observed or done. Subject and Attributes may have been
// written by an attacker.
type Event struct {
	ID         string
	At         time.Time
	ReceivedAt time.Time
	ServerID   string // empty for hub-wide events
	Kind       string // see internal/core
	Severity   wardenv1.Severity
	Title      string // written by the hub
	Actor      string // who did it, when the hub knows
	Subject    string
	Attributes map[string]string
}

func category(kind string) string {
	c, _, _ := strings.Cut(kind, ".")
	return c
}

// isChange selects the events that make up the change timeline. Failed logins
// are attempts, not changes, and would drown everything else.
func isChange(kind string) bool {
	switch category(kind) {
	case "change", "account", "file", "job", "container":
		return true
	}
	return kind == core.EventLoginSucceeded
}

// InsertEvents stores a batch and returns the IDs that were new, so that an
// agent resending after a reconnect is processed once. Oversized attributes
// are cut rather than rejected, which would make the agent resend for ever.
func (s *Store) InsertEvents(ctx context.Context, events []Event) ([]string, error) {
	if len(events) > maxEventBatch {
		return nil, fmt.Errorf("insert events: batch too large: %w", ErrInvalid)
	}
	for _, e := range events {
		if e.ID == "" || len(e.ID) > 64 || e.Kind == "" || len(e.Kind) > 64 {
			return nil, fmt.Errorf("insert events: id and kind: %w", ErrInvalid)
		}
	}
	var fresh []string
	err := inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO events (id, at, received_at, server_id, kind, category, is_change,
			severity, title, actor, subject, attributes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO NOTHING`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		now := s.now()
		for _, e := range events {
			at := e.At
			// A wrong clock must not put events where retention never reaches.
			if at.IsZero() || at.After(now.Add(clockSlack)) {
				at = now
			}
			res, err := stmt.ExecContext(ctx, e.ID, ms(at), ms(now), e.ServerID, e.Kind, category(e.Kind), isChange(e.Kind),
				int32(e.Severity), clip(e.Title, 512), clip(e.Actor, 200), clip(e.Subject, core.MaxAttributeBytes),
				jsonText(boundAttributes(e.Attributes)))
			if err != nil {
				return err
			}
			if affected(res, nil) == nil {
				fresh = append(fresh, e.ID)
			}
		}
		return nil
	})
	if err != nil {
		return nil, wrap("insert events", err)
	}
	return fresh, nil
}

func boundAttributes(in map[string]string) map[string]string {
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make(map[string]string, min(len(keys), core.MaxAttributes))
	for _, k := range keys[:min(len(keys), core.MaxAttributes)] {
		out[clip(k, 64)] = clip(in[k], core.MaxAttributeBytes)
	}
	return out
}

const eventColumns = `SELECT id, at, received_at, server_id, kind, severity, title, actor, subject, attributes FROM events`

func scanEvent(r scanner) (Event, error) {
	var e Event
	var at, received int64
	var attrs string
	if err := r.Scan(&e.ID, &at, &received, &e.ServerID, &e.Kind, &e.Severity, &e.Title, &e.Actor, &e.Subject, &attrs); err != nil {
		return e, err
	}
	e.At, e.ReceivedAt = fromMS(at), fromMS(received)
	return e, fromJSON(attrs, &e.Attributes)
}

func eventKey(e Event) (int64, string) { return ms(e.At), e.ID }

// Event returns one event.
func (s *Store) Event(ctx context.Context, id string) (Event, error) {
	e, err := scanEvent(s.core.r.QueryRowContext(ctx, eventColumns+` WHERE id = ?`, id))
	return e, wrap("get event", err)
}

// EventFilter narrows a list; zero fields do not filter.
type EventFilter struct {
	ServerID string
	Category string // the part of the kind before the dot: "login", "file", "job"
	Kind     string
	Since    time.Time
	Until    time.Time
}

func (f EventFilter) where() where {
	var w where
	if f.ServerID != "" {
		w.add("server_id = ?", f.ServerID)
	}
	if f.Kind != "" {
		w.add("category = ? AND kind = ?", category(f.Kind), f.Kind)
	}
	if f.Category != "" {
		w.add("category = ?", f.Category)
	}
	if !f.Since.IsZero() {
		w.add("at >= ?", ms(f.Since))
	}
	if !f.Until.IsZero() {
		w.add("at <= ?", ms(f.Until))
	}
	return w
}

// Events lists events, newest first.
func (s *Store) Events(ctx context.Context, f EventFilter, p PageRequest) (Page[Event], error) {
	out, err := page(ctx, s.core.r, p, eventColumns, f.where(), "at", "id", scanEvent, eventKey)
	return out, wrap("list events", err)
}

const completeDeploymentQuery = `UPDATE events SET attributes = json_insert(attributes, ?, ?)
	WHERE kind = 'change.deploy' AND json_extract(attributes, '$.deployment_uuid') = ?`

// CompleteDeployment adds the commit and its message to the stored change of a
// deployment, leaving its ID, time and any value already there. Other keys are
// ignored. ErrNotFound means no such change is stored.
func (s *Store) CompleteDeployment(ctx context.Context, deploymentUUID string, attributes map[string]string) error {
	if deploymentUUID == "" || len(deploymentUUID) > 128 {
		return fmt.Errorf("complete deployment: uuid: %w", ErrInvalid)
	}
	return wrap("complete deployment", inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		for _, key := range []string{"commit", "commit_message"} {
			value := clip(attributes[key], core.MaxAttributeBytes)
			if value == "" {
				continue
			}
			if err := affected(tx.ExecContext(ctx, completeDeploymentQuery, "$."+key, value, deploymentUUID)); err != nil {
				return err
			}
		}
		return nil
	}))
}

// Changes lists the change timeline, newest first. Category and Kind of the
// filter apply as for Events.
func (s *Store) Changes(ctx context.Context, f EventFilter, p PageRequest) (Page[Event], error) {
	w := f.where()
	w.add("is_change = 1")
	out, err := page(ctx, s.core.r, p, eventColumns, w, "at", "id", scanEvent, eventKey)
	return out, wrap("list changes", err)
}

// CountEventsSince counts what a server has had stored since t, by when the hub
// received it.
func (s *Store) CountEventsSince(ctx context.Context, serverID string, t time.Time) (int, error) {
	var n int
	err := s.core.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM events WHERE server_id = ? AND received_at >= ?`,
		serverID, ms(t)).Scan(&n)
	return n, wrap("count events", err)
}
