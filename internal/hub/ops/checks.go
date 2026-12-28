package ops

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/store"
)

// uiChecks are the read-only checks a person runs from a server's page, each
// with the names its findings may carry under "untrusted".
var uiChecks = map[string][]string{
	"pending_updates": {"package", "installed", "available"},
	"ssh_keys":        {"user", "type", "fingerprint", "comment"},
	"waf_requests":    {"at", "rule", "source_ip", "events", "message"},
}

// Bounds on what an agent's check result may hold.
const (
	maxCheckOutput   = 128 << 10
	maxCheckFindings = 201 // the agent's 200 and its note of what was left out
	// A command sent this long ago is not going to be answered.
	staleCheck = time.Hour
)

// CheckResult is the latest run of a check on a server.
type CheckResult struct {
	Check       string     `json:"check"`
	Status      string     `json:"status"` // "none", "running", "succeeded" or "failed"
	OperationID string     `json:"operation_id,omitempty"`
	CollectedAt *time.Time `json:"collected_at,omitempty"`
	Error       string     `json:"error,omitempty"`
	Findings    []Finding  `json:"findings"`
}

// Finding is one thing a check noticed.
type Finding struct {
	Level     string            `json:"level"`
	Title     string            `json:"title"`
	Detail    string            `json:"detail,omitempty"`
	Untrusted map[string]string `json:"untrusted,omitempty"`
}

// checkRun is what the hub remembers of the latest run.
type checkRun struct {
	OperationID string    `json:"operation_id"`
	CommandID   string    `json:"command_id"`
	At          time.Time `json:"at"`
}

func checkKey(serverID, name string) string { return "internal.check." + serverID + "." + name }

func (s *Service) checkTarget(ctx context.Context, serverID, name string) (store.Server, error) {
	v, err := s.store.Server(ctx, serverID)
	if err != nil {
		return v, lookup(err)
	}
	if uiChecks[name] == nil {
		return v, ErrNotFound
	}
	return v, nil
}

// latestCheck reads the last run and its command; ok is false when there is
// none to speak of.
func (s *Service) latestCheck(ctx context.Context, serverID, name string) (checkRun, store.Command, bool, error) {
	var run checkRun
	var cmd store.Command
	raw, err := s.store.Setting(ctx, checkKey(serverID, name))
	if errors.Is(err, store.ErrNotFound) {
		return run, cmd, false, nil
	}
	if err == nil {
		err = json.Unmarshal(raw, &run)
	}
	if err != nil {
		return run, cmd, false, lookup(err)
	}
	cmd, err = s.store.Command(ctx, run.CommandID)
	if errors.Is(err, store.ErrNotFound) {
		return run, cmd, false, nil
	}
	return run, cmd, err == nil, lookup(err)
}

func (s *Service) running(run checkRun, cmd store.Command) bool {
	switch cmd.Status {
	case store.CommandQueued:
		return s.now().Before(cmd.ExpiresAt)
	case store.CommandSent:
		return s.now().Sub(run.At) < staleCheck
	}
	return false
}

// StartCheck runs a read-only check now and returns the operation. While one is
// running, that one is returned and nothing is queued.
func (s *Service) StartCheck(ctx context.Context, a Actor, serverID, name string) (string, error) {
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return "", err
	}
	v, err := s.checkTarget(ctx, serverID, name)
	if err != nil {
		return "", err
	}
	if v.Status == store.ServerPending {
		return "", conflict("Server %s is not enrolled yet", v.Name)
	}
	s.checkMu.Lock()
	defer s.checkMu.Unlock()
	run, cmd, found, err := s.latestCheck(ctx, serverID, name)
	if err != nil {
		return "", err
	}
	if found && s.running(run, cmd) {
		return run.OperationID, nil
	}
	if err := s.audit(ctx, a, "check.run", serverID, name); err != nil {
		return "", err
	}
	id, err := s.automatic(ctx, a, "check.run", "Run check "+name, serverID, "check", func(c *wardenv1.Command) {
		c.Body = &wardenv1.Command_RunCheck{RunCheck: &wardenv1.RunCheck{Check: name}}
	})
	if err != nil {
		return "", err
	}
	st, err := s.loadState(ctx, id)
	if err != nil {
		return "", lookup(err)
	}
	raw, err := json.Marshal(checkRun{OperationID: id, CommandID: st.Stages[0][0].Commands[0].ID, At: s.now()})
	if err != nil {
		return "", err
	}
	return id, lookup(s.store.SetSetting(ctx, checkKey(serverID, name), raw))
}

// Check returns the latest run of a check.
func (s *Service) Check(ctx context.Context, a Actor, serverID, name string) (CheckResult, error) {
	out := CheckResult{Check: name, Status: "none", Findings: []Finding{}}
	if err := person(a, store.RoleViewer); err != nil {
		return out, err
	}
	if _, err := s.checkTarget(ctx, serverID, name); err != nil {
		return out, err
	}
	run, cmd, found, err := s.latestCheck(ctx, serverID, name)
	if err != nil || !found {
		return out, err
	}
	out.OperationID = run.OperationID
	if s.running(run, cmd) {
		out.Status = "running"
		return out, nil
	}
	out.Status = "failed"
	if !cmd.CompletedAt.IsZero() {
		out.CollectedAt = &cmd.CompletedAt
	}
	switch cmd.Status {
	case store.CommandSucceeded:
		findings, ok := parseFindings(name, cmd.Output)
		if !ok {
			out.Error = "the server's answer cannot be read"
			return out, nil
		}
		out.Status, out.Findings = "succeeded", findings
	case store.CommandQueued, store.CommandExpired:
		out.Error = "the command expired before the server received it"
	case store.CommandSent:
		out.Error = "the server did not answer"
	default:
		out.Error = visible(cmd.Error, 300)
	}
	return out, nil
}

// visible is clean text without the characters that hide or reorder it.
func visible(v string, n int) string {
	return clean(strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, v), n)
}

// parseFindings reads an agent's answer, which may be anything: it is bounded,
// and only the fields of this check are kept.
func parseFindings(name string, output []byte) ([]Finding, bool) {
	if len(output) > maxCheckOutput {
		return nil, false
	}
	var in struct {
		Check    string `json:"check"`
		Findings []struct {
			Level     string         `json:"level"`
			Title     string         `json:"title"`
			Detail    string         `json:"detail"`
			Untrusted map[string]any `json:"untrusted"`
		} `json:"findings"`
	}
	if json.Unmarshal(output, &in) != nil || in.Check != name {
		return nil, false
	}
	out := []Finding{}
	for _, f := range in.Findings[:min(len(in.Findings), maxCheckFindings)] {
		level := f.Level
		if !slices.Contains([]string{"info", "warning", "danger"}, level) {
			level = "warning"
		}
		v := Finding{Level: level, Title: visible(f.Title, 200), Detail: visible(f.Detail, 500)}
		for _, key := range uiChecks[name] {
			if text, ok := f.Untrusted[key].(string); ok {
				if v.Untrusted == nil {
					v.Untrusted = map[string]string{}
				}
				v.Untrusted[key] = visible(text, 512)
			}
		}
		out = append(out, v)
	}
	return out, true
}
