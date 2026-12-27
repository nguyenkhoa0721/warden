package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
)

// Backup writes consistent copies of core.db and metrics.db into dir, which
// must not already hold them. Writers are not blocked.
func (s *Store) Backup(ctx context.Context, dir string) error {
	if s.readOnly {
		return fmt.Errorf("back up: %w", ErrReadOnly)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create backup directory: %w", err)
	}
	for _, name := range []string{CoreFile, MetricsFile} {
		if err := backupFile(ctx, filepath.Join(s.dir, name), filepath.Join(dir, name)); err != nil {
			return fmt.Errorf("back up %s: %w", name, err)
		}
	}
	return nil
}

func backupFile(ctx context.Context, src, dst string) (err error) {
	// VACUUM INTO accepts an existing empty file, which fixes its mode first.
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("destination exists: %w", ErrConflict)
	}
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(dst)
		}
	}()
	source, err := dsn(src, url.Values{"_pragma": {"busy_timeout(5000)"}})
	if err != nil {
		return err
	}
	// A connection of its own: the writer must stay free while this runs.
	db, err := sql.Open("sqlite", source)
	if err != nil {
		return err
	}
	defer db.Close()
	_, err = db.ExecContext(ctx, "VACUUM INTO ?", dst)
	return err
}

// Verify checks a restored or backed-up database file without changing it:
// page integrity, foreign keys, a schema version this program knows and, for
// core.db, the audit chain.
func Verify(ctx context.Context, kind Database, path string) error {
	steps, err := migrations(kind)
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("verify: %w", err)
	}
	source, err := dsn(path, url.Values{"mode": {"ro"}, "_pragma": {"busy_timeout(5000)"}})
	if err != nil {
		return err
	}
	db, err := sql.Open("sqlite", source)
	if err != nil {
		return fmt.Errorf("verify: %w", err)
	}
	defer db.Close()

	results, err := collect(ctx, db, scanString, "PRAGMA integrity_check(10)")
	if err != nil {
		return fmt.Errorf("integrity check: %w", err)
	}
	if len(results) != 1 || results[0] != "ok" {
		return fmt.Errorf("integrity check: %v", results)
	}
	broken, err := db.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return fmt.Errorf("foreign key check: %w", err)
	}
	bad := broken.Next()
	if err := errors.Join(broken.Err(), broken.Close()); err != nil {
		return fmt.Errorf("foreign key check: %w", err)
	}
	if bad {
		return errors.New("foreign key check: dangling references")
	}
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	switch {
	case version > len(steps):
		return ErrSchemaTooNew
	case version == 0:
		return errors.New("verify: database has no schema")
	}
	if kind == CoreDB {
		return verifyAudit(ctx, db)
	}
	return nil
}
