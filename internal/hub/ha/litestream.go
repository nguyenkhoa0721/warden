// Package ha keeps a second copy of the hub usable: replication health with
// Litestream, the standby's restore loop, detection of a dead primary, the
// takeover that only a person can start, the external heartbeat and the daily
// restore test.
//
// Litestream 0.5 cannot encrypt before uploading. Secret columns of core.db are
// encrypted by the store; the rest relies on the bucket's own encryption.
package ha

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// ReplicaConfig describes where core.db is replicated to. Credentials are not
// part of it: Litestream reads them from its environment, see Environment.
type ReplicaConfig struct {
	DBPath string // absolute path of the primary's core.db, also on the standby

	Type     string // "s3" or "file"
	Bucket   string
	Path     string // prefix in the bucket, or a directory for "file"; give each hub its own
	Region   string
	Endpoint string // for S3-compatible services

	MetricsAddr string // loopback host:port, optional

	// DisableRetention leaves old files to the bucket's lifecycle rules, so the
	// token needs no right to delete. The bucket then grows until they run.
	DisableRetention bool
}

// Environment returns the variables that give Litestream its S3 credentials.
func Environment(accessKeyID, secretAccessKey string) []string {
	return []string{"LITESTREAM_ACCESS_KEY_ID=" + accessKeyID, "LITESTREAM_SECRET_ACCESS_KEY=" + secretAccessKey}
}

// yamlString quotes a value. A dollar sign is refused because Litestream
// expands it from the environment.
func yamlString(name, v string) (string, error) {
	if strings.ContainsRune(v, '$') || strings.ContainsFunc(v, unicode.IsControl) || len(v) > 1024 {
		return "", fmt.Errorf("ha: %s holds characters that are not allowed", name)
	}
	b, err := json.Marshal(v)
	return string(b), err
}

// YAML renders the configuration file: one-second sync and point-in-time
// restore for 14 days.
func (c ReplicaConfig) YAML() ([]byte, error) {
	if !filepath.IsAbs(c.DBPath) {
		return nil, errors.New("ha: database path must be absolute")
	}
	switch c.Type {
	case "s3":
		if c.Bucket == "" || c.Path == "" {
			return nil, errors.New("ha: bucket and path are required")
		}
	case "file":
		if !filepath.IsAbs(c.Path) {
			return nil, errors.New("ha: replica directory must be absolute")
		}
	default:
		return nil, errors.New("ha: replica type must be s3 or file")
	}
	var b bytes.Buffer
	var fail error
	line := func(prefix, name, v string) {
		q, err := yamlString(name, v)
		if err != nil {
			fail = err
		}
		fmt.Fprintf(&b, "%s%s: %s\n", prefix, name, q)
	}
	if c.MetricsAddr != "" {
		host, _, err := net.SplitHostPort(c.MetricsAddr)
		if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
			return nil, errors.New("ha: metrics must listen on a loopback address")
		}
		line("", "addr", c.MetricsAddr)
	}
	b.WriteString("snapshot:\n  interval: 24h\n  retention: 336h\n")
	if c.DisableRetention {
		b.WriteString("retention:\n  enabled: false\n")
	}
	b.WriteString("dbs:\n")
	line("  - ", "path", c.DBPath)
	b.WriteString("    replica:\n")
	line("      ", "type", c.Type)
	line("      ", "path", c.Path)
	for _, kv := range [][2]string{{"bucket", c.Bucket}, {"region", c.Region}, {"endpoint", c.Endpoint}} {
		if kv[1] != "" {
			line("      ", kv[0], kv[1])
		}
	}
	b.WriteString("      sync-interval: 1s\n")
	return b.Bytes(), fail
}

// WriteConfig writes the file with mode 0600, replacing any previous one.
func WriteConfig(path string, c ReplicaConfig) error {
	b, err := c.YAML()
	if err != nil {
		return err
	}
	if err := writeFile(path, b); err != nil {
		return fmt.Errorf("ha: write litestream configuration: %w", err)
	}
	return nil
}

// Runner runs a program with exactly the given environment and returns its
// standard output.
type Runner func(ctx context.Context, path string, args, env []string) ([]byte, error)

// Litestream runs the external program. Its replicate command is run by the
// service manager, with the file WriteConfig wrote.
type Litestream struct {
	Binary     string // absolute path
	ConfigPath string // absolute path
	DBPath     string // as in the configuration
	Env        []string
	Timeout    time.Duration // of one command; 10 minutes
	Runner     Runner        // nil runs the program
}

const (
	maxStdout = 16 << 20
	maxStderr = 2 << 10
)

type capped struct {
	bytes.Buffer
	limit int
	over  bool
}

// Write keeps the first limit bytes and swallows the rest, so the program is
// never blocked.
func (c *capped) Write(p []byte) (int, error) {
	keep := min(len(p), c.limit-c.Len())
	c.over = c.over || keep < len(p)
	c.Buffer.Write(p[:keep])
	return len(p), nil
}

func execRunner(ctx context.Context, path string, args, env []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = append([]string{}, env...)
	cmd.WaitDelay = 5 * time.Second
	stdout, stderr := &capped{limit: maxStdout}, &capped{limit: maxStderr}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Run(); err != nil {
		msg := stderr.String()
		for _, e := range env {
			if _, v, ok := strings.Cut(e, "="); ok && v != "" {
				msg = strings.ReplaceAll(msg, v, "[redacted]")
			}
		}
		return nil, fmt.Errorf("%w: %q", err, strings.TrimSpace(msg))
	}
	if stdout.over {
		return nil, errors.New("output too large")
	}
	return stdout.Bytes(), nil
}

func (l *Litestream) run(ctx context.Context, args ...string) ([]byte, error) {
	for _, p := range []string{l.Binary, l.ConfigPath, l.DBPath} {
		if !filepath.IsAbs(p) {
			return nil, errors.New("ha: litestream paths must be absolute")
		}
	}
	timeout := l.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	run := l.Runner
	if run == nil {
		run = execRunner
	}
	out, err := run(ctx, l.Binary, args, l.Env)
	if err != nil && ctx.Err() != nil {
		// "signal: killed" would not say that the store did not answer in time.
		err = fmt.Errorf("%w: %v", ctx.Err(), err)
	}
	return out, err
}

// Restore writes the newest replicated database to out, which must not exist,
// and has Litestream run a quick integrity check on it.
func (l *Litestream) Restore(ctx context.Context, out string) error {
	if !filepath.IsAbs(out) {
		return errors.New("ha: output path must be absolute")
	}
	if _, err := l.run(ctx, "restore", "-config", l.ConfigPath, "-integrity-check", "quick", "-o", out, "--", l.DBPath); err != nil {
		return fmt.Errorf("ha: litestream restore: %w", err)
	}
	return nil
}

// listTimeout bounds the calls made to watch replication: an unreachable
// store must be reported long before a restore would give up on it.
const listTimeout = 30 * time.Second

// Newest returns the time of the newest file in the replica, to the second.
// For S3 this is when the object was uploaded, not when its data was committed.
// It advances only while the database is written to, see LagMonitor.
func (l *Litestream) Newest(ctx context.Context) (time.Time, error) {
	newest, _, err := l.head(ctx)
	return newest, err
}

// head returns the newest upload time and the highest transaction ID in the
// replica.
func (l *Litestream) head(ctx context.Context) (time.Time, uint64, error) {
	ctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	// Level 0 is short and normally holds the newest; all levels are listed
	// only when it is empty.
	for _, level := range []string{"0", "all"} {
		out, err := l.run(ctx, "ltx", "-config", l.ConfigPath, "-level", level, "-json", "--", l.DBPath)
		if err != nil {
			return time.Time{}, 0, fmt.Errorf("ha: litestream ltx: %w", err)
		}
		var files []struct {
			MaxTXID   string    `json:"max_txid"`
			Timestamp time.Time `json:"timestamp"`
		}
		if err := json.Unmarshal(out, &files); err != nil {
			return time.Time{}, 0, errors.New("ha: litestream ltx: unexpected output")
		}
		var newest time.Time
		var txid uint64
		for _, f := range files {
			if f.Timestamp.After(newest) {
				newest = f.Timestamp
			}
			if n, err := strconv.ParseUint(f.MaxTXID, 16, 64); err == nil {
				txid = max(txid, n)
			}
		}
		if !newest.IsZero() {
			return newest, txid, nil
		}
	}
	return time.Time{}, 0, errors.New("ha: the replica is empty")
}

// Diverged reports whether the replica holds a later transaction than this
// database has produced, which means something else writes to the same path.
// Only the writer that is behind can see it, and it is briefly true while
// Litestream starts on a database restored from the replica. It belongs on the
// primary: a standby produces no transactions.
func (l *Litestream) Diverged(ctx context.Context) (bool, error) {
	// The replica first: the local position only grows, so for a sole writer
	// it cannot be read as smaller than what was uploaded before.
	_, remote, err := l.head(ctx)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	out, err := l.run(ctx, "status", "-config", l.ConfigPath, "-json", "--", l.DBPath)
	if err != nil {
		return false, fmt.Errorf("ha: litestream status: %w", err)
	}
	var states []struct {
		LocalTXID string `json:"local_txid"`
	}
	if err := json.Unmarshal(out, &states); err != nil || len(states) != 1 {
		return false, errors.New("ha: litestream status: unexpected output")
	}
	local, err := strconv.ParseUint(states[0].LocalTXID, 16, 64)
	if err != nil {
		return false, errors.New("ha: litestream status: no local position")
	}
	return remote > local, nil
}
