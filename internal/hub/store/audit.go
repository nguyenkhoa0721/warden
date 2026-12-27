package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// Actor types in the audit log.
const (
	ActorUser   = "user"
	ActorAI     = "ai"
	ActorHub    = "hub"
	ActorServer = "server"
)

// AuditEntry is one line of the audit log. Seq and At are assigned on append.
type AuditEntry struct {
	Seq       int64
	At        time.Time
	ActorType string
	Actor     string
	Action    string
	Target    string
	Detail    string // no secrets
}

// AuditError names the first entry at which the chain does not hold.
type AuditError struct {
	Seq    int64
	Reason string
}

func (e *AuditError) Error() string {
	return fmt.Sprintf("store: audit log broken at entry %d: %s", e.Seq, e.Reason)
}

// auditHash length-prefixes every field so that no two entries encode alike.
func auditHash(prev []byte, e AuditEntry) []byte {
	b := binary.BigEndian.AppendUint64(nil, uint64(e.Seq))
	b = binary.BigEndian.AppendUint64(b, uint64(ms(e.At)))
	b = append(b, associated("warden-audit-v1", string(prev), e.ActorType, e.Actor, e.Action, e.Target, e.Detail)...)
	h := sha256.Sum256(b)
	return h[:]
}

type rowQuerier interface {
	querier
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func auditAnchor(ctx context.Context, q rowQuerier) (seq int64, hash []byte, err error) {
	err = q.QueryRowContext(ctx, `SELECT seq, hash FROM audit_anchor WHERE id = 1`).Scan(&seq, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, make([]byte, sha256.Size), nil
	}
	return seq, hash, err
}

func auditHead(ctx context.Context, q rowQuerier) (seq int64, hash []byte, err error) {
	err = q.QueryRowContext(ctx, `SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&seq, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return auditAnchor(ctx, q)
	}
	return seq, hash, err
}

// AppendAudit adds an entry to the chain.
func (s *Store) AppendAudit(ctx context.Context, e AuditEntry) (AuditEntry, error) {
	e.Actor, e.Action = clip(e.Actor, 200), clip(e.Action, 200)
	e.Target, e.Detail = clip(e.Target, 1024), clip(e.Detail, 16<<10)
	err := inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		seq, prev, err := auditHead(ctx, tx)
		if err != nil {
			return err
		}
		e.Seq, e.At = seq+1, fromMS(ms(s.now()))
		_, err = tx.ExecContext(ctx, `INSERT INTO audit_log (seq, at, actor_type, actor, action, target, detail, prev_hash, hash)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, e.Seq, ms(e.At), e.ActorType, e.Actor, e.Action, e.Target, e.Detail, prev, auditHash(prev, e))
		return err
	})
	return e, wrap("append audit", err)
}

const auditColumns = `SELECT seq, at, actor_type, actor, action, target, detail FROM audit_log`

func scanAudit(r scanner) (AuditEntry, error) {
	var e AuditEntry
	var at int64
	err := r.Scan(&e.Seq, &at, &e.ActorType, &e.Actor, &e.Action, &e.Target, &e.Detail)
	e.At = fromMS(at)
	return e, err
}

// AuditLog lists entries, newest first.
func (s *Store) AuditLog(ctx context.Context, p PageRequest) (Page[AuditEntry], error) {
	out, err := page(ctx, s.core.r, p, auditColumns, where{}, "seq", "''", scanAudit,
		func(e AuditEntry) (int64, string) { return e.Seq, "" })
	return out, wrap("list audit log", err)
}

// AuditHead returns the newest entry's number and hash. The chain alone cannot
// show that entries were cut off the end, so keeping this elsewhere can.
func (s *Store) AuditHead(ctx context.Context) (int64, []byte, error) {
	seq, hash, err := auditHead(ctx, s.core.r)
	return seq, hash, wrap("get audit head", err)
}

// VerifyAudit checks the whole chain and returns an *AuditError naming the
// first entry that is missing or altered.
func (s *Store) VerifyAudit(ctx context.Context) error {
	return verifyAudit(ctx, s.core.r)
}

func verifyAudit(ctx context.Context, db *sql.DB) error {
	// One transaction, so that pruning cannot move the anchor mid-check.
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return wrap("verify audit", err)
	}
	defer func() { _ = tx.Rollback() }()
	seq, prev, err := auditAnchor(ctx, tx)
	if err != nil {
		return wrap("verify audit", err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT seq, at, actor_type, actor, action, target, detail, prev_hash, hash
		FROM audit_log ORDER BY seq`)
	if err != nil {
		return wrap("verify audit", err)
	}
	defer rows.Close()
	for rows.Next() {
		var e AuditEntry
		var at int64
		var storedPrev, hash []byte
		if err := rows.Scan(&e.Seq, &at, &e.ActorType, &e.Actor, &e.Action, &e.Target, &e.Detail, &storedPrev, &hash); err != nil {
			return &AuditError{Seq: seq + 1, Reason: "unreadable"}
		}
		e.At = fromMS(at)
		switch {
		case e.Seq != seq+1:
			return &AuditError{Seq: seq + 1, Reason: "missing"}
		case !bytes.Equal(storedPrev, prev):
			return &AuditError{Seq: e.Seq, Reason: "does not follow the previous entry"}
		case !bytes.Equal(hash, auditHash(prev, e)):
			return &AuditError{Seq: e.Seq, Reason: "contents do not match the hash"}
		}
		seq, prev = e.Seq, hash
	}
	return wrap("verify audit", rows.Err())
}
