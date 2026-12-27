// Package store is the hub's persistence: two SQLite databases, their schema,
// the queries on them, field encryption and the audit chain.
//
// core.db holds configuration, incidents, events and the audit log and is
// replicated continuously. metrics.db holds measurements and the latest state
// reported by each server, and is only backed up daily.
package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// Errors callers can test for with errors.Is.
var (
	ErrNotFound     = errors.New("store: not found")
	ErrConflict     = errors.New("store: conflict")
	ErrInvalid      = errors.New("store: invalid argument")
	ErrSchemaTooNew = errors.New("store: database schema is newer than this program")
	ErrSchemaTooOld = errors.New("store: database schema is older than this program")
	ErrReadOnly     = errors.New("store: opened read only")
	ErrFull         = errors.New("store: no room left")
)

// File names of the two databases inside the data directory.
const (
	CoreFile    = "core.db"
	MetricsFile = "metrics.db"
)

// Limits on list sizes.
const (
	DefaultLimit = 50
	MaxLimit     = 200
)

const (
	readConns  = 4
	pruneBatch = 500
)

// PageRequest asks for one page of a list.
type PageRequest struct {
	Limit  int    // 0 means DefaultLimit; capped at MaxLimit
	Cursor string // NextCursor of the previous page, or empty
}

// Page is one page of a list. NextCursor is empty on the last page.
type Page[T any] struct {
	Items      []T
	NextCursor string
}

// Retention says how long rows are kept. Zero fields take the default.
type Retention struct {
	Events      time.Duration // events not attached to an incident; 90 days
	Incidents   time.Duration // closed incidents; 1 year
	Audit       time.Duration // 1 year, and never less
	RawMetrics  time.Duration // 48 hours
	Metrics1m   time.Duration // 14 days
	Metrics15m  time.Duration // 1 year
	Traffic     time.Duration // 30 days
	Commands    time.Duration // finished commands; 90 days
	Recordings  time.Duration // terminal session rows; 90 days
	ExpiredBans time.Duration // kept to lengthen repeat bans; 90 days
}

func (r Retention) withDefaults() Retention {
	day := 24 * time.Hour
	def := func(p *time.Duration, d time.Duration) {
		if *p <= 0 {
			*p = d
		}
	}
	def(&r.Events, 90*day)
	def(&r.Incidents, 365*day)
	def(&r.Audit, 365*day)
	r.Audit = max(r.Audit, 365*day)
	def(&r.RawMetrics, 48*time.Hour)
	def(&r.Metrics1m, 14*day)
	def(&r.Metrics15m, 365*day)
	def(&r.Traffic, 30*day)
	def(&r.Commands, 90*day)
	def(&r.Recordings, 90*day)
	def(&r.ExpiredBans, 90*day)
	return r
}

// Options configures Open.
type Options struct {
	Dir       string  // created with mode 0700 when missing
	Cipher    *Cipher // required: encrypts secret columns
	Now       func() time.Time
	Retention Retention
}

type database struct {
	w *sql.DB // a single connection, so writers queue here and not in SQLite
	r *sql.DB
}

// Store gives access to both databases. It is safe for concurrent use.
type Store struct {
	dir      string
	core     database
	metrics  database // nil handles when a read-only store has no metrics.db
	readOnly bool
	cipher   *Cipher
	now      func() time.Time
	keep     Retention
}

func newStore(o Options) (*Store, error) {
	if o.Dir == "" || o.Cipher == nil {
		return nil, fmt.Errorf("open store: directory and cipher are required: %w", ErrInvalid)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Store{dir: o.Dir, cipher: o.Cipher, now: o.Now, keep: o.Retention.withDefaults()}, nil
}

// OpenReadOnly opens the databases of a hub that must not change them, such as
// a standby serving its restored copy. It migrates nothing and refuses a schema
// other than its own. metrics.db may be absent, in which case there are no
// measurements, server states or probe results. Everything that writes returns
// ErrReadOnly; that includes signing in, which creates a session.
func OpenReadOnly(ctx context.Context, o Options) (*Store, error) {
	s, err := newStore(o)
	if err != nil {
		return nil, err
	}
	s.readOnly = true
	if s.core, err = openReadOnly(ctx, filepath.Join(o.Dir, CoreFile), CoreDB); err != nil {
		return nil, fmt.Errorf("open %s: %w", CoreFile, err)
	}
	s.metrics, err = openReadOnly(ctx, filepath.Join(o.Dir, MetricsFile), MetricsDB)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		_ = s.Close()
		return nil, fmt.Errorf("open %s: %w", MetricsFile, err)
	}
	return s, nil
}

// ReadOnly says the store was opened with OpenReadOnly, as a standby's is.
func (s *Store) ReadOnly() bool { return s.readOnly }

// openReadOnly gives the writer handle the same restrictions as the readers, so
// SQLite itself rejects every write.
func openReadOnly(ctx context.Context, path string, kind Database) (database, error) {
	steps, err := migrations(kind)
	if err != nil {
		return database{}, err
	}
	if _, err := os.Stat(path); err != nil {
		return database{}, err
	}
	source, err := dsn(path, url.Values{"mode": {"ro"}, "_pragma": {"query_only(1)", "busy_timeout(5000)", "foreign_keys(1)"}})
	if err != nil {
		return database{}, err
	}
	var d database
	if d.r, err = sql.Open("sqlite", source); err != nil {
		return database{}, err
	}
	d.r.SetMaxOpenConns(readConns)
	var version int
	err = d.r.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version)
	switch {
	case err != nil:
		err = fmt.Errorf("read schema version: %w", err)
	case version > len(steps):
		err = ErrSchemaTooNew
	case version < len(steps):
		err = ErrSchemaTooOld
	}
	if err == nil {
		d.w, err = sql.Open("sqlite", source)
	}
	if err != nil {
		_ = d.r.Close()
		return database{}, err
	}
	d.w.SetMaxOpenConns(1)
	return d, nil
}

// Open opens or creates the databases in o.Dir and applies pending migrations.
func Open(ctx context.Context, o Options) (*Store, error) {
	s, err := newStore(o)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	// Sequence numbers and the audit log must survive power loss, so core.db
	// syncs every commit. Losing the last samples of a graph is acceptable.
	if s.core, err = openDatabase(ctx, filepath.Join(o.Dir, CoreFile), "FULL", CoreDB); err != nil {
		return nil, fmt.Errorf("open %s: %w", CoreFile, err)
	}
	if s.metrics, err = openDatabase(ctx, filepath.Join(o.Dir, MetricsFile), "NORMAL", MetricsDB); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("open %s: %w", MetricsFile, err)
	}
	return s, nil
}

// Close closes both databases.
func (s *Store) Close() error {
	var errs []error
	for _, db := range []*sql.DB{s.core.r, s.core.w, s.metrics.r, s.metrics.w} {
		if db != nil {
			errs = append(errs, db.Close())
		}
	}
	return errors.Join(errs...)
}

func dsn(path string, params url.Values) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	u := url.URL{Scheme: "file", Path: abs, RawQuery: params.Encode()}
	return u.String(), nil
}

// openDatabase leaves wal_autocheckpoint at its default and never checkpoints
// explicitly: Litestream owns checkpointing and only needs the application not
// to truncate the WAL under it.
func openDatabase(ctx context.Context, path, synchronous string, kind Database) (database, error) {
	// SQLite gives the WAL and shared-memory files the mode of the database.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return database{}, err
	}
	if err := f.Close(); err != nil {
		return database{}, err
	}
	pragmas := []string{"busy_timeout(5000)", "foreign_keys(1)", "synchronous(" + synchronous + ")"}
	wdsn, err := dsn(path, url.Values{"_pragma": append([]string{"journal_mode(WAL)"}, pragmas...), "_txlock": {"immediate"}})
	if err != nil {
		return database{}, err
	}
	rdsn, err := dsn(path, url.Values{"_pragma": append([]string{"query_only(1)"}, pragmas...)})
	if err != nil {
		return database{}, err
	}
	var d database
	if d.w, err = sql.Open("sqlite", wdsn); err != nil {
		return database{}, err
	}
	d.w.SetMaxOpenConns(1)
	if err := migrate(ctx, d.w, kind); err != nil {
		_ = d.w.Close()
		return database{}, err
	}
	if d.r, err = sql.Open("sqlite", rdsn); err != nil {
		_ = d.w.Close()
		return database{}, err
	}
	d.r.SetMaxOpenConns(readConns)
	d.r.SetMaxIdleConns(readConns)
	return d, nil
}

// inTx runs fn in a write transaction and commits it when fn returns nil.
func inTx(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// wrap names the operation and turns driver errors into the package's errors.
func wrap(op string, err error) error {
	if err == nil {
		return nil
	}
	var se *sqlite.Error
	switch {
	case errors.As(err, &se) && se.Code()&0xff == sqlite3.SQLITE_READONLY:
		err = ErrReadOnly
	case errors.Is(err, sql.ErrNoRows):
		err = ErrNotFound
	case errors.As(err, &se):
		switch se.Code() {
		case sqlite3.SQLITE_CONSTRAINT_UNIQUE, sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY:
			err = fmt.Errorf("%w: %v", ErrConflict, se)
		case sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY:
			err = fmt.Errorf("%w: referenced row is missing", ErrNotFound)
		case sqlite3.SQLITE_CONSTRAINT_CHECK:
			err = fmt.Errorf("%w: %v", ErrInvalid, se)
		}
	}
	return fmt.Errorf("%s: %w", op, err)
}

type querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

type scanner interface{ Scan(...any) error }

// collect runs a query and scans every row. Every caller bounds the result
// with LIMIT or by the nature of the table.
func collect[T any](ctx context.Context, q querier, scan func(scanner) (T, error), query string, args ...any) ([]T, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func scanString(r scanner) (v string, err error) { return v, r.Scan(&v) }

// affected turns a statement that changed nothing into ErrNotFound.
func affected(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) execOne(ctx context.Context, op, query string, args ...any) error {
	return wrap(op, affected(s.core.w.ExecContext(ctx, query, args...)))
}

// deleteBatches repeats a DELETE limited to pruneBatch rows until it removes
// fewer, so the writer is never held for long.
func deleteBatches(ctx context.Context, db *sql.DB, query string, args ...any) (int64, error) {
	var total int64
	args = append(args, pruneBatch)
	for {
		res, err := db.ExecContext(ctx, query, args...)
		if err != nil {
			return total, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
		if n < pruneBatch {
			return total, nil
		}
	}
}

// NewID returns a new time-ordered identifier.
func NewID() string { return uuid.Must(uuid.NewV7()).String() }

// Times are stored as Unix milliseconds; 0 stands for the zero time.
func ms(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func fromMS(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.UnixMilli(v).UTC()
}

func hashSecret(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return h[:]
}

// jsonText encodes values whose types cannot fail to marshal.
func jsonText(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "null"
	}
	return string(b)
}

func fromJSON(s string, v any) error {
	if s == "" || s == "null" {
		return nil
	}
	return json.Unmarshal([]byte(s), v)
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func placeholders(n int) string { return strings.TrimSuffix(strings.Repeat("?,", n), ",") }

// where joins constant SQL fragments; values only ever travel in args.
type where struct {
	clauses []string
	args    []any
}

func (w *where) add(clause string, args ...any) {
	w.clauses = append(w.clauses, clause)
	w.args = append(w.args, args...)
}

func (w *where) String() string {
	if len(w.clauses) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(w.clauses, " AND ")
}

func (p PageRequest) limit() int {
	if p.Limit <= 0 {
		return DefaultLimit
	}
	return min(p.Limit, MaxLimit)
}

// A cursor is the sort key of the last row returned: rows added or removed
// between two requests cannot shift the next page.
func encodeCursor(key int64, id string) string {
	b := binary.BigEndian.AppendUint64(nil, uint64(key))
	return base64.RawURLEncoding.EncodeToString(append(b, id...))
}

func decodeCursor(c string) (int64, string, error) {
	b, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil || len(b) < 8 || len(b) > 256 {
		return 0, "", fmt.Errorf("cursor: %w", ErrInvalid)
	}
	return int64(binary.BigEndian.Uint64(b)), string(b[8:]), nil
}

// pageQuery adds the keyset condition, order and limit of one page. It asks for
// one row more than the page to learn whether another follows.
func pageQuery(p PageRequest, query string, w where, keyCol, idCol string) (string, []any, error) {
	if p.Cursor != "" {
		k, id, err := decodeCursor(p.Cursor)
		if err != nil {
			return "", nil, err
		}
		w.add("("+keyCol+", "+idCol+") < (?, ?)", k, id)
	}
	q := query + w.String() + " ORDER BY " + keyCol + " DESC, " + idCol + " DESC LIMIT ?"
	return q, append(w.args, p.limit()+1), nil
}

// page lists rows newest first by (keyCol, idCol). query is a SELECT without
// WHERE or ORDER BY; key returns those two columns of a scanned row.
func page[T any](ctx context.Context, db *sql.DB, p PageRequest, query string, w where, keyCol, idCol string,
	scan func(scanner) (T, error), key func(T) (int64, string)) (Page[T], error) {
	q, args, err := pageQuery(p, query, w, keyCol, idCol)
	if err != nil {
		return Page[T]{}, err
	}
	n := p.limit()
	items, err := collect(ctx, db, scan, q, args...)
	if err != nil {
		return Page[T]{}, err
	}
	out := Page[T]{Items: items}
	if len(items) > n {
		out.Items = items[:n]
		out.NextCursor = encodeCursor(key(items[n-1]))
	}
	return out, nil
}
