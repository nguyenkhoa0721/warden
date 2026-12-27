package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// Incident severities and statuses.
const (
	IncidentLow      = "low"
	IncidentHigh     = "high"
	IncidentCritical = "critical"

	IncidentOpen   = "open"
	IncidentClosed = "closed"
)

const maxTimeline = 1000

// SuggestedAction is a next step offered with an incident.
type SuggestedAction struct {
	Action string          `json:"action"`
	Label  string          `json:"label"`
	Params json.RawMessage `json:"params,omitempty"`
}

// Incident groups related signals on one server.
type Incident struct {
	ID               string
	ServerID         string
	ServerName       string // empty once the server is deleted
	Title            string
	Severity         string
	Status           string
	Score            int
	SuggestedActions []SuggestedAction
	AcknowledgedBy   string
	AcknowledgedAt   time.Time
	OpenedAt         time.Time
	UpdatedAt        time.Time
	ClosedAt         time.Time
}

// IncidentNote is something a person or AI did to an incident.
type IncidentNote struct {
	At     time.Time
	Actor  string
	Action string // "acknowledge", "close", "reopen"
	Note   string
}

// CreateIncident opens an incident over the given stored events.
func (s *Store) CreateIncident(ctx context.Context, in Incident, eventIDs []string) (Incident, error) {
	in.ID, in.Status = NewID(), IncidentOpen
	in.OpenedAt = fromMS(ms(s.now()))
	in.UpdatedAt = in.OpenedAt
	err := inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO incidents (id, server_id, title, severity, status, score, suggested_actions,
			opened_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, in.ID, in.ServerID, clip(in.Title, 512), in.Severity,
			in.Status, in.Score, jsonText(in.SuggestedActions), ms(in.OpenedAt), ms(in.UpdatedAt)); err != nil {
			return err
		}
		return linkEvents(ctx, tx, in.ID, eventIDs)
	})
	return in, wrap("create incident", err)
}

func linkEvents(ctx context.Context, tx *sql.Tx, incidentID string, eventIDs []string) error {
	if len(eventIDs) > maxTimeline {
		return fmt.Errorf("too many events: %w", ErrInvalid)
	}
	for _, id := range eventIDs {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO incident_events (incident_id, event_id) VALUES (?, ?)`,
			incidentID, id); err != nil {
			return err
		}
	}
	return nil
}

// UpdateIncident replaces title, severity, score and suggested actions and
// attaches further events.
func (s *Store) UpdateIncident(ctx context.Context, in Incident, eventIDs []string) error {
	return wrap("update incident", inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(ctx, `UPDATE incidents SET title = ?, severity = ?, score = ?, suggested_actions = ?,
			updated_at = ? WHERE id = ?`, clip(in.Title, 512), in.Severity, in.Score, jsonText(in.SuggestedActions),
			ms(s.now()), in.ID)); err != nil {
			return err
		}
		return linkEvents(ctx, tx, in.ID, eventIDs)
	}))
}

const incidentColumns = `SELECT i.id, i.server_id, COALESCE(s.name, ''), i.title, i.severity, i.status, i.score,
	i.suggested_actions, i.acknowledged_by, i.acknowledged_at, i.opened_at, i.updated_at, i.closed_at
	FROM incidents i LEFT JOIN servers s ON s.id = i.server_id`

func scanIncident(r scanner) (Incident, error) {
	var in Incident
	var actions string
	var ack, opened, updated, closed int64
	if err := r.Scan(&in.ID, &in.ServerID, &in.ServerName, &in.Title, &in.Severity, &in.Status, &in.Score, &actions,
		&in.AcknowledgedBy, &ack, &opened, &updated, &closed); err != nil {
		return in, err
	}
	in.AcknowledgedAt, in.OpenedAt, in.UpdatedAt, in.ClosedAt = fromMS(ack), fromMS(opened), fromMS(updated), fromMS(closed)
	return in, fromJSON(actions, &in.SuggestedActions)
}

// Incident returns one incident.
func (s *Store) Incident(ctx context.Context, id string) (Incident, error) {
	in, err := scanIncident(s.core.r.QueryRowContext(ctx, incidentColumns+` WHERE i.id = ?`, id))
	return in, wrap("get incident", err)
}

// ActiveIncident returns the server's open incident updated at or after since,
// which is what new signals are merged into.
func (s *Store) ActiveIncident(ctx context.Context, serverID string, since time.Time) (Incident, error) {
	in, err := scanIncident(s.core.r.QueryRowContext(ctx, incidentColumns+
		` WHERE i.server_id = ? AND i.status = 'open' AND i.updated_at >= ? ORDER BY i.opened_at DESC, i.id DESC LIMIT 1`,
		serverID, ms(since)))
	return in, wrap("get active incident", err)
}

// IncidentFilter narrows a list; zero fields do not filter.
type IncidentFilter struct {
	Statuses []string
	Severity string
	ServerID string
}

// Incidents lists incidents, most recently opened first.
func (s *Store) Incidents(ctx context.Context, f IncidentFilter, p PageRequest) (Page[Incident], error) {
	var w where
	if len(f.Statuses) > 2 {
		return Page[Incident]{}, fmt.Errorf("list incidents: statuses: %w", ErrInvalid)
	}
	if len(f.Statuses) > 0 {
		args := make([]any, len(f.Statuses))
		for i, v := range f.Statuses {
			args[i] = v
		}
		w.add("i.status IN ("+placeholders(len(args))+")", args...)
	}
	if f.Severity != "" {
		w.add("i.severity = ?", f.Severity)
	}
	if f.ServerID != "" {
		w.add("i.server_id = ?", f.ServerID)
	}
	out, err := page(ctx, s.core.r, p, incidentColumns, w, "i.opened_at", "i.id", scanIncident,
		func(in Incident) (int64, string) { return ms(in.OpenedAt), in.ID })
	return out, wrap("list incidents", err)
}

// IncidentTimeline returns an incident's events, oldest first.
func (s *Store) IncidentTimeline(ctx context.Context, id string) ([]Event, error) {
	out, err := collect(ctx, s.core.r, scanEvent, eventColumns+
		` WHERE id IN (SELECT event_id FROM incident_events WHERE incident_id = ?) ORDER BY at, id LIMIT ?`, id, maxTimeline)
	return out, wrap("get incident timeline", err)
}

// AcknowledgeIncident records that someone has seen it.
func (s *Store) AcknowledgeIncident(ctx context.Context, id, actor, note string) error {
	return s.noteIncident(ctx, "acknowledge", id, actor, note, `UPDATE incidents
		SET acknowledged_by = ?2, acknowledged_at = ?1, updated_at = ?1 WHERE id = ?3`)
}

// CloseIncident closes an open incident.
func (s *Store) CloseIncident(ctx context.Context, id, actor, note string) error {
	return s.noteIncident(ctx, "close", id, actor, note, `UPDATE incidents
		SET status = 'closed', closed_at = ?1, updated_at = ?1 WHERE id = ?3 AND status = 'open' AND ?2 IS NOT NULL`)
}

// ReopenIncident reopens a closed incident.
func (s *Store) ReopenIncident(ctx context.Context, id, actor, note string) error {
	return s.noteIncident(ctx, "reopen", id, actor, note, `UPDATE incidents
		SET status = 'open', closed_at = 0, updated_at = ?1 WHERE id = ?3 AND status = 'closed' AND ?2 IS NOT NULL`)
}

// noteIncident runs an update taking time, actor and ID, and logs it.
func (s *Store) noteIncident(ctx context.Context, action, id, actor, note, update string) error {
	err := inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		now := ms(s.now())
		if err := affected(tx.ExecContext(ctx, update, now, actor, id)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO incident_notes (incident_id, at, actor, action, note) VALUES (?, ?, ?, ?, ?)`,
			id, now, actor, action, clip(note, 4096))
		return err
	})
	return s.missingOrConflict(ctx, wrap(action+" incident", err), `SELECT 1 FROM incidents WHERE id = ?`, id)
}

// IncidentNotes returns what was done to an incident, oldest first.
func (s *Store) IncidentNotes(ctx context.Context, id string) ([]IncidentNote, error) {
	out, err := collect(ctx, s.core.r, func(r scanner) (IncidentNote, error) {
		var n IncidentNote
		var at int64
		err := r.Scan(&at, &n.Actor, &n.Action, &n.Note)
		n.At = fromMS(at)
		return n, err
	}, `SELECT at, actor, action, note FROM incident_notes WHERE incident_id = ? ORDER BY id LIMIT 500`, id)
	return out, wrap("list incident notes", err)
}
