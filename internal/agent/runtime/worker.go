package runtime

import (
	"context"
	"errors"
	"time"

	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/remediate"
	"warden/internal/agent/watch"
	"warden/internal/command"
	"warden/internal/core"
)

const (
	maxPayload = 4 << 20
	maxOutput  = 2 << 20
	maxReason  = 300
)

// job is a command waiting for the worker.
type job struct {
	signed *wardenv1.SignedCommand
	link   *link
	dialed time.Time // when the connection that carried it was opened
	id     string    // read before verification: a label, nothing more
	kind   string
}

// safeKinds are what safe mode still does: the firewall, the agent itself, and
// whatever undoes something done to the server, which a crash must not leave
// stuck.
var safeKinds = map[string]bool{
	"unfreeze_workload": true, "release_isolated_peer": true, "block_isolated_peer": true,
	"apply_firewall": true, "confirm_firewall": true, "rollback_firewall": true,
	"sync_allowlist": true, "sync_bans": true, "isolate_server": true, "release_isolation": true,
	"update_agent": true, "update_trust": true, "assume_leadership": true,
}

var timeouts = map[string]time.Duration{
	"apply_firewall":   time.Minute,
	"collect_snapshot": 20 * time.Second,
	"freeze_workload":  time.Minute,
	"restart_unit":     70 * time.Second,
	"remove_job":       3 * time.Minute, // stopping a unit can take a while
	"test_path":        45 * time.Second,
	"isolate_server":   time.Minute,
	"update_agent":     5 * time.Minute,
	"set_app_sec":      4 * time.Minute,
	"run_check":        11 * time.Minute, // verifying every package is slow
	// Listing, installing and a little more, so that systemd's limit ends
	// the installation before this one gives up on it.
	"update_packages": remediate.UpdateRuntime + 10*time.Minute,
}

func timeoutFor(kind string) time.Duration { return or(timeouts[kind], 30*time.Second) }

// receive queues a command from a hub. It never blocks the connection.
func (a *Agent) receive(l *link, dialed time.Time, signed *wardenv1.SignedCommand) {
	j := job{signed: signed, link: l, dialed: dialed}
	if len(signed.GetPayload()) <= maxPayload {
		peek := &wardenv1.Command{}
		if proto.Unmarshal(signed.GetPayload(), peek) == nil {
			j.kind = command.Kind(peek)
			if len(peek.GetId()) <= 128 {
				j.id = peek.GetId()
			}
		}
	}
	// Read before the leader: it only drops once the leader has been set.
	taking := l.leading.Load() > 0
	switch {
	case !taking && l.url != a.leaderURL() && j.kind != "assume_leadership":
		a.reject(l, j, "this hub is not the leader")
	case a.safe && !safeKinds[j.kind]:
		a.reject(l, j, "the agent is in safe mode")
	default:
		if j.kind == "assume_leadership" {
			l.leading.Add(1)
		}
		select {
		case a.jobs <- j:
		default:
			if j.kind == "assume_leadership" {
				l.leading.Add(-1)
			}
			a.reject(l, j, "the agent is busy, send it again")
		}
	}
}

func (a *Agent) reject(l *link, j job, reason string) {
	a.Emit(watch.High(core.EventCommandRejected, j.kind, map[string]string{"reason": reason}))
	l.send(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_CommandResult{CommandResult: &wardenv1.CommandResult{
		CommandId: j.id, Status: wardenv1.CommandResult_STATUS_REJECTED, Error: reason,
	}}})
}

// refusal says why a command was not accepted, using fixed words only.
func refusal(err error) string {
	for target, reason := range map[error]string{
		command.ErrUnknownKey:   "unknown signing key",
		command.ErrBadSignature: "invalid signature",
		command.ErrMalformed:    "malformed command",
		command.ErrNotAllowed:   "the key may not sign this command",
		command.ErrWrongServer:  "addressed to another server",
		command.ErrExpired:      "outside its validity period",
		command.ErrReplayed:     "sequence already used",
		command.ErrStaleTerm:    "stale leadership term",
	} {
		if errors.Is(err, target) {
			return reason
		}
	}
	return "the command could not be recorded"
}

func (a *Agent) worker(ctx context.Context) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		a.pulse.beat("commands", 30*time.Second)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case j := <-a.jobs:
			restarting := a.process(ctx, j)
			if j.kind == "assume_leadership" {
				j.link.leading.Add(-1)
			}
			if restarting {
				return // nothing else runs while the binary is replaced
			}
		}
	}
}

// process runs one command and reports whether the agent is about to restart.
func (a *Agent) process(ctx context.Context, j job) (restarting bool) {
	// Decided again here: what a hub sent right behind assume_leadership was
	// queued on trust, and the leader may have changed since any was queued.
	if j.link.url != a.leaderURL() && j.kind != "assume_leadership" {
		a.reject(j.link, j, "this hub is not the leader")
		return false
	}
	a.journal.begin(j.id, j.kind)
	cmd, err := a.verifier.Verify(j.signed)
	if err != nil {
		a.journal.abandon()
		// A hub that missed the answer asks again; repeat it rather than
		// overwrite it with a refusal.
		if errors.Is(err, command.ErrReplayed) && (a.checkRunning(j.id) || a.updateRunning(j.id)) {
			return false // its result will come
		}
		if old, ok := a.journal.lookup(j.id); ok && errors.Is(err, command.ErrReplayed) {
			a.publish(&wardenv1.CommandResult{CommandId: old.ID, Status: old.Status, Error: old.Error})
			return false
		}
		a.log.Warn("command refused", "kind", j.kind, "error", err)
		a.reject(j.link, j, refusal(err))
		return false
	}
	kind := command.Kind(cmd)
	if c := cmd.GetRunCheck(); c != nil {
		a.startCheck(a.runCtx, cmd.GetId(), c.GetCheck())
		return false
	}
	if c := cmd.GetUpdatePackages(); c != nil {
		a.startUpdate(a.runCtx, cmd.GetId(), c.GetPackages())
		return false
	}
	timeout := timeoutFor(kind)
	a.pulse.beat("commands", timeout+30*time.Second)
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var res outcome
	if err := guard(cctx, func(ctx context.Context) error {
		res = a.execute(ctx, cmd, j)
		return nil
	}, a.log); err != nil {
		res = outcome{err: err}
	}
	if errors.Is(res.err, ErrRestart) {
		// The journal keeps the command open until the new binary answers.
		select {
		case a.restart <- struct{}{}:
		default:
		}
		return true
	}
	status, reason := res.status, ""
	if res.err != nil {
		status, reason = wardenv1.CommandResult_STATUS_FAILED, watch.Clean(res.err.Error(), maxReason)
		a.log.Warn("command failed", "kind", kind, "error", res.err)
	} else if status == 0 {
		status = wardenv1.CommandResult_STATUS_SUCCEEDED
	}
	if len(res.output) > maxOutput {
		res.output = nil
		reason = "the output was too large"
	}
	a.complete(cmd.GetId(), kind, status, reason, res.output)
	if res.redial {
		for _, l := range a.hubLinks() {
			l.redial()
		}
	}
	return false
}
