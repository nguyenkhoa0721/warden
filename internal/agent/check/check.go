// Package check holds the built-in, read-only checks behind the RunCheck
// command. A check reports facts about the server and changes nothing on it.
// Titles and details are fixed text; whatever came from the server is under
// "untrusted".
package check

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"warden/internal/agent/dockerapi"
	"warden/internal/agent/watch"
	"warden/internal/agent/watch/files"
)

// Check names.
const (
	PackageIntegrity = "package_integrity"
	FileIntegrity    = "file_integrity"
	SSHDConfig       = "sshd_config"
	PendingUpdates   = "pending_updates"
	DockerExposure   = "docker_exposure"
	ListeningPorts   = "listening_ports"
	SSHKeys          = "ssh_keys"
	WAFRequests      = "waf_requests"
)

// Finding levels, mildest first. A result is OK when nothing is above info.
const (
	LevelInfo    = "info"
	LevelWarning = "warning"
	LevelDanger  = "danger"
)

const (
	// MaxOutput bounds the JSON a check returns.
	MaxOutput   = 64 << 10
	maxFindings = 200
	maxValue    = 512
)

// Finding is one thing a check noticed.
type Finding struct {
	Level     string            `json:"level"`
	Title     string            `json:"title"`
	Detail    string            `json:"detail"`
	Untrusted map[string]string `json:"untrusted,omitempty"`
}

// Result is what a check returns, encoded as JSON.
type Result struct {
	Check    string    `json:"check"`
	OK       bool      `json:"ok"`
	Findings []Finding `json:"findings"`
}

// ErrBusy means another check is still running.
var ErrBusy = errors.New("another check is running")

// UnknownError names a check that does not exist.
type UnknownError struct{ Name string }

func (e *UnknownError) Error() string {
	return fmt.Sprintf("unknown check %q", watch.Clean(e.Name, 64))
}

// Docker is the part of dockerapi.Client the checks use.
type Docker interface {
	Containers(ctx context.Context) ([]dockerapi.Container, error)
}

// Options configure a Runner. FS is required.
type Options struct {
	FS *watch.FS
	// Baseline is read by file_integrity and never written.
	Baseline watch.Baseline
	// Targets and Extra must match those of the files watcher.
	Targets []files.Target
	Extra   []string
	Docker  Docker // nil when the server has no Docker
	Now     func() time.Time
	Logger  *slog.Logger
	// Command replaces running a fixed program, and VerifyPackages replaces
	// dpkg --verify and rpm -Va.
	Command        func(ctx context.Context, program string, args ...string) ([]byte, error)
	VerifyPackages func(context.Context) (map[string]string, error)
}

type check struct {
	timeout time.Duration
	run     func(*Runner, context.Context) ([]Finding, error)
}

var checks = map[string]check{
	PackageIntegrity: {10 * time.Minute, (*Runner).packageIntegrity},
	FileIntegrity:    {5 * time.Minute, (*Runner).fileIntegrity},
	SSHDConfig:       {30 * time.Second, (*Runner).sshdConfig},
	PendingUpdates:   {2 * time.Minute, (*Runner).pendingUpdates},
	DockerExposure:   {time.Minute, (*Runner).dockerExposure},
	ListeningPorts:   {time.Minute, (*Runner).listeningPorts},
	SSHKeys:          {time.Minute, (*Runner).sshKeys},
	WAFRequests:      {time.Minute, (*Runner).wafRequests},
}

// Names returns the checks in alphabetical order.
func Names() []string {
	out := make([]string, 0, len(checks))
	for name := range checks {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// Runner runs checks, one at a time.
type Runner struct {
	o    Options
	busy chan struct{}
}

// New returns a Runner.
func New(o Options) *Runner {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.Command == nil {
		o.Command = func(ctx context.Context, program string, args ...string) ([]byte, error) {
			// Room for a full page of alerts with their events.
			limit := 2 << 20
			if program == cscli {
				limit = maxAlertBytes
			}
			return watch.Output(ctx, 2*time.Minute, limit, program, args...)
		}
	}
	return &Runner{o: o, busy: make(chan struct{}, 1)}
}

// Run runs the named check and returns its Result as JSON of at most MaxOutput
// bytes. A check that could not look reports that as a finding; the error is
// for an unknown name, a busy runner or a cancelled context.
func (r *Runner) Run(ctx context.Context, name string) ([]byte, error) {
	c, ok := checks[name]
	if !ok {
		return nil, &UnknownError{name}
	}
	select {
	case r.busy <- struct{}{}:
		defer func() { <-r.busy }()
	default:
		return nil, ErrBusy
	}
	limited, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	// Programs started from here inherit the priority.
	restore := watch.LowerIOPriority()
	defer restore()
	findings, err := c.run(r, limited)
	if ctx.Err() != nil {
		return nil, fmt.Errorf("run check: %w", ctx.Err())
	}
	if err != nil {
		r.o.Logger.Warn("check incomplete", "check", name, "error", err)
		findings = append(findings, Finding{Level: LevelWarning, Title: "Could not run a check",
			Detail: "The check did not finish, so the result is incomplete. See the agent log."})
	}
	return encode(name, findings)
}

var rank = map[string]int{LevelDanger: 0, LevelWarning: 1, LevelInfo: 2}

// encode keeps the most serious findings that fit.
func encode(name string, findings []Finding) ([]byte, error) {
	slices.SortStableFunc(findings, func(a, b Finding) int { return rank[a.Level] - rank[b.Level] })
	res := Result{Check: name, OK: len(findings) == 0 || findings[0].Level == LevelInfo, Findings: []Finding{}}
	// Room for the envelope and the note that something was left out.
	size, dropped := 1024, 0
	for _, f := range findings {
		for k, v := range f.Untrusted {
			f.Untrusted[k] = watch.Clean(v, maxValue)
		}
		b, err := json.Marshal(f)
		if err != nil {
			return nil, fmt.Errorf("encode finding: %w", err)
		}
		if len(res.Findings) >= maxFindings || size+len(b)+1 > MaxOutput {
			dropped++
			continue
		}
		size += len(b) + 1
		res.Findings = append(res.Findings, f)
	}
	if dropped > 0 {
		res.Findings = append(res.Findings, Finding{Level: LevelInfo, Title: "Result truncated",
			Detail: plural(dropped, "more item") + " not shown."})
	}
	return json.Marshal(res)
}

// plural writes a count with its noun in the singular or plural.
func plural[N int | uint64](n N, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
