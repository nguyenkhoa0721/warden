package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"warden/internal/hub/alert"
)

const (
	maxPendingAlerts = 1000
	// Room for the longest message the alert package builds, escaped as JSON.
	maxAlertBytes = 64 << 10
)

var _ alert.Persistence = (*Store)(nil)

// AlertChannel is how delivery through one channel has gone.
type AlertChannel struct {
	Channel     string
	LastSentAt  time.Time
	LastError   string // must not carry secrets
	LastErrorAt time.Time
	LastTestAt  time.Time
	TestFailed  bool
}

// SaveAlertChannel replaces a channel's status.
func (s *Store) SaveAlertChannel(ctx context.Context, c AlertChannel) error {
	if c.Channel == "" || len(c.Channel) > 100 {
		return fmt.Errorf("save alert channel: %w", ErrInvalid)
	}
	_, err := s.core.w.ExecContext(ctx, `INSERT OR REPLACE INTO alert_channels
		(channel, last_sent_at, last_error, last_error_at, last_test_at, test_failed) VALUES (?, ?, ?, ?, ?, ?)`,
		c.Channel, ms(c.LastSentAt), clip(c.LastError, 512), ms(c.LastErrorAt), ms(c.LastTestAt), c.TestFailed)
	return wrap("save alert channel", err)
}

// AlertChannels returns the saved statuses ordered by channel.
func (s *Store) AlertChannels(ctx context.Context) ([]AlertChannel, error) {
	out, err := collect(ctx, s.core.r, func(r scanner) (AlertChannel, error) {
		var c AlertChannel
		var sent, failed, tested int64
		err := r.Scan(&c.Channel, &sent, &c.LastError, &failed, &tested, &c.TestFailed)
		c.LastSentAt, c.LastErrorAt, c.LastTestAt = fromMS(sent), fromMS(failed), fromMS(tested)
		return c, err
	}, `SELECT channel, last_sent_at, last_error, last_error_at, last_test_at, test_failed FROM alert_channels ORDER BY channel LIMIT 100`)
	return out, wrap("list alert channels", err)
}

// SaveAlert inserts a pending alert or replaces the one with the same message
// ID. It holds text an attacker may have written and is encrypted at rest. When
// 1000 are waiting a new one is refused with ErrFull, keeping those that tell
// how the trouble began.
func (s *Store) SaveAlert(ctx context.Context, p alert.PendingAlert) error {
	id := p.Message.ID
	if id == "" || len(id) > 64 {
		return fmt.Errorf("save alert: id: %w", ErrInvalid)
	}
	data, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("save alert: %w", err)
	}
	if len(data) > maxAlertBytes {
		return fmt.Errorf("save alert: too large: %w", ErrInvalid)
	}
	sealed, err := s.cipher.Seal("alerts_pending", "data", id, data)
	if err != nil {
		return fmt.Errorf("save alert: %w", err)
	}
	return wrap("save alert", inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE alerts_pending SET data = ? WHERE id = ?`, sealed, id)
		if err != nil || affected(res, nil) == nil {
			return err
		}
		res, err = tx.ExecContext(ctx, `INSERT INTO alerts_pending (id, queued_at, data)
			SELECT ?, ?, ? WHERE (SELECT COUNT(*) FROM alerts_pending) < ?`, id, ms(p.QueuedAt), sealed, maxPendingAlerts)
		if err == nil && affected(res, nil) != nil {
			err = ErrFull
		}
		return err
	}))
}

// DeleteAlert forgets a delivered alert. A missing one is not an error.
func (s *Store) DeleteAlert(ctx context.Context, id string) error {
	_, err := s.core.w.ExecContext(ctx, `DELETE FROM alerts_pending WHERE id = ?`, id)
	return wrap("delete alert", err)
}

// PendingAlerts returns the waiting alerts, oldest first. A damaged record is
// passed over so that it cannot hold back the others; it is an error only when
// none can be read.
func (s *Store) PendingAlerts(ctx context.Context) ([]alert.PendingAlert, error) {
	type row struct {
		id     string
		sealed []byte
	}
	rows, err := collect(ctx, s.core.r, func(r scanner) (v row, err error) { return v, r.Scan(&v.id, &v.sealed) },
		`SELECT id, data FROM alerts_pending ORDER BY queued_at, id LIMIT ?`, maxPendingAlerts)
	if err != nil {
		return nil, wrap("list pending alerts", err)
	}
	var out []alert.PendingAlert
	var damaged error
	for _, r := range rows {
		var p alert.PendingAlert
		data, err := s.cipher.Open("alerts_pending", "data", r.id, r.sealed)
		if err == nil {
			err = json.Unmarshal(data, &p)
		}
		if err != nil {
			damaged = err
			continue
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, wrap("list pending alerts", damaged)
	}
	return out, nil
}
