package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
)

//go:embed migrations
var migrationFiles embed.FS

// Database names one of the two database files.
type Database string

// The two databases.
const (
	CoreDB    Database = "core"
	MetricsDB Database = "metrics"
)

// migrations returns the SQL of each version, index 0 being version 1. Files
// are named NNNN_name.sql and numbered without gaps.
func migrations(kind Database) ([]string, error) {
	dir := "migrations/" + string(kind)
	entries, err := fs.ReadDir(migrationFiles, dir)
	if err != nil {
		return nil, fmt.Errorf("list migrations: %w", err)
	}
	out := make([]string, 0, len(entries))
	for i, e := range entries { // ReadDir sorts by name
		number, _, _ := strings.Cut(e.Name(), "_")
		if n, err := strconv.Atoi(number); err != nil || n != i+1 {
			return nil, fmt.Errorf("migration %s is out of order", e.Name())
		}
		b, err := migrationFiles.ReadFile(dir + "/" + e.Name())
		if err != nil {
			return nil, fmt.Errorf("read migration: %w", err)
		}
		out = append(out, string(b))
	}
	return out, nil
}

func migrate(ctx context.Context, db *sql.DB, kind Database) error {
	steps, err := migrations(kind)
	if err != nil {
		return err
	}
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if version > len(steps) {
		return fmt.Errorf("version %d, known %d: %w", version, len(steps), ErrSchemaTooNew)
	}
	for v := version + 1; v <= len(steps); v++ {
		err := inTx(ctx, db, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, steps[v-1]); err != nil {
				return err
			}
			// PRAGMA takes no parameters; v is our own loop counter.
			_, err := tx.ExecContext(ctx, "PRAGMA user_version = "+strconv.Itoa(v))
			return err
		})
		if err != nil {
			return fmt.Errorf("apply %s migration %d: %w", kind, v, err)
		}
	}
	return nil
}
