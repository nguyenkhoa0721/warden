package store

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"time"
)

// Operation and per-server statuses.
const (
	OpRunning              = "running"
	OpAwaitingConfirmation = "awaiting_confirmation"
	OpSucceeded            = "succeeded"
	OpFailed               = "failed"
	OpRolledBack           = "rolled_back"
	OpPartial              = "partial"
)

// Command statuses.
const (
	CommandQueued               = "queued"
	CommandSent                 = "sent"
	CommandSucceeded            = "succeeded"
	CommandFailed               = "failed"
	CommandRejected             = "rejected"
	CommandRolledBack           = "rolled_back"
	CommandAwaitingConfirmation = "awaiting_confirmation"
	CommandExpired              = "expired"
)

const maxCommandOutput = 256 << 10

// Operation is one change a person or the hub asked for, across servers.
type Operation struct {
	ID        string
	Action    string
	Summary   string
	Actor     string
	Status    string
	ConfirmBy time.Time
	CreatedAt time.Time
	UpdatedAt time.Time
	Servers   []OperationServer
}

// OperationServer is how an operation went on one server.
type OperationServer struct {
	ServerID string
	Status   string
	Error    string
}

// Command is a signed command waiting for or answered by an agent. Payload is
// encrypted at rest because it can carry trap contents.
type Command struct {
	ID          string
	OperationID string // optional
	ServerID    string
	KeyID       string
	Sequence    uint64
	Term        uint64
	Kind        string
	Payload     []byte
	Signature   []byte
	Status      string
	Error       string
	Output      []byte
	CreatedAt   time.Time
	ExpiresAt   time.Time
	SentAt      time.Time
	CompletedAt time.Time
}

// AllocateSequence returns the next command sequence number for a key and a
// server. A number is never returned twice.
func (s *Store) AllocateSequence(ctx context.Context, keyID, serverID string) (uint64, error) {
	if keyID == "" || serverID == "" {
		return 0, fmt.Errorf("allocate sequence: %w", ErrInvalid)
	}
	var n uint64
	err := s.core.w.QueryRowContext(ctx, `INSERT INTO command_sequences (key_id, server_id, last)
		VALUES (?, ?, COALESCE((SELECT floor FROM sequence_floor), 0) + 1)
		ON CONFLICT DO UPDATE SET last = MAX(last, COALESCE((SELECT floor FROM sequence_floor), 0)) + 1
		RETURNING last`, keyID, serverID).Scan(&n)
	return n, wrap("allocate sequence", err)
}

// RaiseSequenceFloor makes every later allocation exceed floor. After core.db
// is restored from a replica some numbers may already have been used, so the
// caller raises the floor, for example to the current time in microseconds.
// The floor never goes down.
func (s *Store) RaiseSequenceFloor(ctx context.Context, floor uint64) error {
	if floor > math.MaxInt64/2 {
		return fmt.Errorf("raise sequence floor: %w", ErrInvalid)
	}
	_, err := s.core.w.ExecContext(ctx, `INSERT INTO sequence_floor (id, floor) VALUES (1, ?)
		ON CONFLICT DO UPDATE SET floor = MAX(floor, excluded.floor)`, int64(floor))
	return wrap("raise sequence floor", err)
}

// CreateOperation starts an operation on the given servers. ID, status and
// times are filled in when empty.
func (s *Store) CreateOperation(ctx context.Context, op Operation) (Operation, error) {
	if op.ID == "" {
		op.ID = NewID()
	}
	if op.Status == "" {
		op.Status = OpRunning
	}
	op.CreatedAt = fromMS(ms(s.now()))
	op.UpdatedAt = op.CreatedAt
	err := inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO operations (id, action, summary, actor, status, confirm_by, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, op.ID, op.Action, op.Summary, op.Actor, op.Status, ms(op.ConfirmBy),
			ms(op.CreatedAt), ms(op.UpdatedAt)); err != nil {
			return err
		}
		for i := range op.Servers {
			if op.Servers[i].Status == "" {
				op.Servers[i].Status = OpRunning
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO operation_servers (operation_id, server_id, status, error) VALUES (?, ?, ?, ?)`,
				op.ID, op.Servers[i].ServerID, op.Servers[i].Status, op.Servers[i].Error); err != nil {
				return err
			}
		}
		return nil
	})
	return op, wrap("create operation", err)
}

const operationColumns = `SELECT id, action, summary, actor, status, confirm_by, created_at, updated_at FROM operations`

func scanOperation(r scanner) (Operation, error) {
	var o Operation
	var confirm, created, updated int64
	err := r.Scan(&o.ID, &o.Action, &o.Summary, &o.Actor, &o.Status, &confirm, &created, &updated)
	o.ConfirmBy, o.CreatedAt, o.UpdatedAt = fromMS(confirm), fromMS(created), fromMS(updated)
	return o, err
}

// Operation returns an operation with its per-server results.
func (s *Store) Operation(ctx context.Context, id string) (Operation, error) {
	o, err := scanOperation(s.core.r.QueryRowContext(ctx, operationColumns+` WHERE id = ?`, id))
	if err != nil {
		return Operation{}, wrap("get operation", err)
	}
	o.Servers, err = collect(ctx, s.core.r, func(r scanner) (v OperationServer, err error) {
		return v, r.Scan(&v.ServerID, &v.Status, &v.Error)
	}, `SELECT server_id, status, error FROM operation_servers WHERE operation_id = ? ORDER BY server_id`, id)
	return o, wrap("get operation", err)
}

// Operations lists operations, newest first, with their per-server results.
// An empty statuses lists all.
func (s *Store) Operations(ctx context.Context, statuses []string, p PageRequest) (Page[Operation], error) {
	if len(statuses) > 6 {
		return Page[Operation]{}, fmt.Errorf("list operations: statuses: %w", ErrInvalid)
	}
	out, err := page(ctx, s.core.r, p, operationColumns, statusFilter(statuses), "created_at", "id", scanOperation,
		func(o Operation) (int64, string) { return ms(o.CreatedAt), o.ID })
	if err != nil || len(out.Items) == 0 {
		return out, wrap("list operations", err)
	}
	index := make(map[string]*Operation, len(out.Items))
	ids := make([]any, len(out.Items))
	for i := range out.Items {
		ids[i], index[out.Items[i].ID] = out.Items[i].ID, &out.Items[i]
	}
	type row struct {
		operation string
		result    OperationServer
	}
	rows, err := collect(ctx, s.core.r, func(r scanner) (v row, err error) {
		return v, r.Scan(&v.operation, &v.result.ServerID, &v.result.Status, &v.result.Error)
	}, `SELECT operation_id, server_id, status, error FROM operation_servers WHERE operation_id IN (`+
		placeholders(len(ids))+`) ORDER BY operation_id, server_id`, ids...)
	if err != nil {
		return Page[Operation]{}, wrap("list operations", err)
	}
	for _, r := range rows {
		o := index[r.operation]
		o.Servers = append(o.Servers, r.result)
	}
	return out, nil
}

func statusFilter(statuses []string) where {
	var w where
	if len(statuses) > 0 {
		args := make([]any, len(statuses))
		for i, v := range statuses {
			args[i] = v
		}
		w.add("status IN ("+placeholders(len(args))+")", args...)
	}
	return w
}

// UnfinishedOperations returns operations still running or awaiting
// confirmation, without per-server results, for resuming after a restart.
func (s *Store) UnfinishedOperations(ctx context.Context) ([]Operation, error) {
	out, err := collect(ctx, s.core.r, scanOperation,
		operationColumns+` WHERE status IN ('running','awaiting_confirmation') ORDER BY created_at, id LIMIT 500`)
	return out, wrap("list operations", err)
}

// SetOperationStatus updates an operation; confirmBy may be zero.
func (s *Store) SetOperationStatus(ctx context.Context, id, status string, confirmBy time.Time) error {
	return s.execOne(ctx, "set operation status", `UPDATE operations SET status = ?, confirm_by = ?, updated_at = ? WHERE id = ?`,
		status, ms(confirmBy), ms(s.now()), id)
}

// SetOperationServer updates one server's result.
func (s *Store) SetOperationServer(ctx context.Context, operationID string, r OperationServer) error {
	return s.execOne(ctx, "set operation server", `UPDATE operation_servers SET status = ?, error = ?
		WHERE operation_id = ? AND server_id = ?`, r.Status, clip(r.Error, 2048), operationID, r.ServerID)
}

// EnqueueCommand stores a signed command for delivery.
func (s *Store) EnqueueCommand(ctx context.Context, c Command) error {
	sealed, err := s.cipher.Seal("commands", "payload", c.ID, c.Payload)
	if err != nil {
		return fmt.Errorf("enqueue command: %w", err)
	}
	var op any
	if c.OperationID != "" {
		op = c.OperationID
	}
	_, err = s.core.w.ExecContext(ctx, `INSERT INTO commands (id, operation_id, server_id, key_id, sequence, term, kind,
		payload, signature, status, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?)`,
		c.ID, op, c.ServerID, c.KeyID, c.Sequence, c.Term, c.Kind, sealed, c.Signature, ms(s.now()), ms(c.ExpiresAt))
	return wrap("enqueue command", err)
}

const commandColumns = `SELECT id, COALESCE(operation_id, ''), server_id, key_id, sequence, term, kind, payload, signature,
	status, error, output, created_at, expires_at, sent_at, completed_at FROM commands`

func (s *Store) scanCommand(r scanner) (Command, error) {
	var c Command
	var sealed []byte
	var created, expires, sent, done int64
	err := r.Scan(&c.ID, &c.OperationID, &c.ServerID, &c.KeyID, &c.Sequence, &c.Term, &c.Kind, &sealed, &c.Signature,
		&c.Status, &c.Error, &c.Output, &created, &expires, &sent, &done)
	if err != nil {
		return c, err
	}
	c.CreatedAt, c.ExpiresAt, c.SentAt, c.CompletedAt = fromMS(created), fromMS(expires), fromMS(sent), fromMS(done)
	c.Payload, err = s.cipher.Open("commands", "payload", c.ID, sealed)
	return c, err
}

// Command returns one command.
func (s *Store) Command(ctx context.Context, id string) (Command, error) {
	c, err := s.scanCommand(s.core.r.QueryRowContext(ctx, commandColumns+` WHERE id = ?`, id))
	return c, wrap("get command", err)
}

const queuedQuery = commandColumns + ` WHERE server_id = ? AND status = 'queued' AND expires_at > ? ORDER BY sequence LIMIT 100`

// QueuedCommands returns a server's unexpired, unsent commands in sequence
// order, which is the order an agent will accept them in.
func (s *Store) QueuedCommands(ctx context.Context, serverID string) ([]Command, error) {
	out, err := collect(ctx, s.core.r, s.scanCommand,
		queuedQuery,
		serverID, ms(s.now()))
	return out, wrap("list queued commands", err)
}

// MarkCommandSent records delivery to the agent.
func (s *Store) MarkCommandSent(ctx context.Context, id string) error {
	return s.execOne(ctx, "mark command sent", `UPDATE commands SET status = 'sent', sent_at = ?
		WHERE id = ? AND status = 'queued'`, ms(s.now()), id)
}

// CompleteCommand records an agent's answer. serverID comes from the agent's
// certificate, so one agent cannot answer for another. A command that already
// has a final status is ErrNotFound.
func (s *Store) CompleteCommand(ctx context.Context, serverID, id, status, message string, output []byte) error {
	switch status {
	case CommandSucceeded, CommandFailed, CommandRejected, CommandRolledBack, CommandAwaitingConfirmation:
	default:
		return fmt.Errorf("complete command: status: %w", ErrInvalid)
	}
	if len(output) > maxCommandOutput {
		return fmt.Errorf("complete command: output too large: %w", ErrInvalid)
	}
	return s.execOne(ctx, "complete command", `UPDATE commands SET status = ?, error = ?, output = ?, completed_at = ?
		WHERE id = ? AND server_id = ? AND status IN ('queued','sent','awaiting_confirmation')`,
		status, clip(message, 2048), output, ms(s.now()), id, serverID)
}

// ExpireCommands marks undelivered commands whose time has passed.
func (s *Store) ExpireCommands(ctx context.Context) (int64, error) {
	res, err := s.core.w.ExecContext(ctx, `UPDATE commands SET status = 'expired' WHERE status = 'queued' AND expires_at <= ?`, ms(s.now()))
	if err != nil {
		return 0, wrap("expire commands", err)
	}
	return res.RowsAffected()
}
