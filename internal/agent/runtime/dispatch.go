package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/check"
	"warden/internal/agent/remediate"
	"warden/internal/agent/update"
	"warden/internal/agent/watch"
	"warden/internal/signer/sshprincipal"
)

type outcome struct {
	status wardenv1.CommandResult_Status // succeeded when zero and err is nil
	output []byte
	err    error
	redial bool // open new hub connections after answering
}

var errUnavailable = errors.New("not available on this server")

func done(err error) outcome { return outcome{err: err} }

func report(v any, err error) outcome {
	if err != nil {
		return outcome{err: err}
	}
	b, err := json.Marshal(v)
	return outcome{output: b, err: err}
}

// execute hands a verified command to whoever owns it.
func (a *Agent) execute(ctx context.Context, cmd *wardenv1.Command, j job) outcome {
	fw, rsp := a.deps.Firewall, a.deps.Responder
	needFW := func(f func() outcome) outcome {
		if fw == nil {
			return done(errUnavailable)
		}
		return f()
	}
	needResponder := func(f func() outcome) outcome {
		if rsp == nil {
			return done(errUnavailable)
		}
		return f()
	}
	needMesh := func(f func() outcome) outcome {
		if a.deps.Mesh == nil {
			return done(errUnavailable)
		}
		return f()
	}
	needRemediator := func(f func() outcome) outcome {
		// The worker already refuses these in safe mode; this is the second
		// lock on commands that change the server.
		if a.deps.Remediator == nil || a.safe {
			return done(errUnavailable)
		}
		return f()
	}
	switch b := cmd.GetBody().(type) {
	case *wardenv1.Command_ApplyFirewall:
		return needFW(func() outcome { return a.applyFirewall(ctx, cmd.GetId(), b.ApplyFirewall) })
	case *wardenv1.Command_ConfirmFirewall:
		return needFW(func() outcome {
			a.mu.Lock()
			applied := a.applyDone
			a.mu.Unlock()
			// Only a connection made since proves the new rules let the
			// hub in.
			if !applied.IsZero() && !j.dialed.After(applied) {
				return done(errors.New("confirmation must arrive over a connection opened after the change"))
			}
			err := fw.Confirm(ctx, b.ConfirmFirewall.GetRevision())
			if err == nil {
				a.clearApply()
			}
			return done(err)
		})
	case *wardenv1.Command_RollbackFirewall:
		return needFW(func() outcome {
			err := fw.Rollback(ctx, b.RollbackFirewall.GetRevision())
			if err == nil {
				a.clearApply()
			}
			return done(err)
		})
	case *wardenv1.Command_SyncBans:
		return needFW(func() outcome {
			res, err := a.bans.fromHub(ctx, b.SyncBans, a.id.approves(j.signed.GetKeyId()))
			return report(res, err)
		})
	case *wardenv1.Command_SyncAllowlist:
		return needFW(func() outcome { return done(fw.SyncAllowlist(ctx, b.SyncAllowlist)) })
	case *wardenv1.Command_IsolateServer:
		return needFW(func() outcome {
			// Evidence first, but nothing about it may delay the cut.
			var evidence []byte
			if rsp != nil && !a.safe {
				sctx, cancel := context.WithTimeout(ctx, timeoutFor("collect_snapshot"))
				snapshot, err := rsp.Snapshot(sctx)
				cancel()
				if err != nil {
					a.log.Warn("snapshot before isolation", "error", err)
				}
				evidence = snapshot
			}
			return outcome{output: evidence, err: fw.Isolate(ctx, b.IsolateServer)}
		})
	case *wardenv1.Command_ReleaseIsolation:
		return needFW(func() outcome { return done(fw.Release(ctx)) })
	case *wardenv1.Command_BlockIsolatedPeer:
		return needFW(func() outcome {
			err := fw.BlockPeer(ctx, b.BlockIsolatedPeer)
			if a.deps.Mesh != nil {
				err = errors.Join(err, a.deps.Mesh.RemovePeer(ctx, b.BlockIsolatedPeer.GetServerId()))
			}
			return done(err)
		})
	case *wardenv1.Command_ReleaseIsolatedPeer:
		return needFW(func() outcome { return done(fw.ReleasePeer(ctx, b.ReleaseIsolatedPeer)) })
	case *wardenv1.Command_SyncMesh:
		return needMesh(func() outcome { return done(a.deps.Mesh.Apply(ctx, b.SyncMesh)) })
	case *wardenv1.Command_SetRelayRole:
		return needMesh(func() outcome { return done(a.deps.Mesh.SetRelayRole(ctx, b.SetRelayRole)) })
	case *wardenv1.Command_TestPath:
		return needMesh(func() outcome { return report(a.deps.Mesh.TestPath(ctx, b.TestPath)) })
	case *wardenv1.Command_FreezeWorkload:
		return needResponder(func() outcome {
			// A freeze no person approved expires by itself.
			class := wardenv1.CommandClass_COMMAND_CLASS_AUTOMATIC
			if a.id.approves(j.signed.GetKeyId()) {
				class = wardenv1.CommandClass_COMMAND_CLASS_APPROVED
			}
			method, err := rsp.Freeze(ctx, b.FreezeWorkload.GetWorkload(), class)
			return report(map[string]string{"method": string(method)}, err)
		})
	case *wardenv1.Command_UnfreezeWorkload:
		return needResponder(func() outcome { return done(rsp.Unfreeze(ctx, b.UnfreezeWorkload.GetWorkload())) })
	case *wardenv1.Command_KillProcess:
		return needResponder(func() outcome { return done(rsp.Kill(ctx, b.KillProcess.GetProcess())) })
	case *wardenv1.Command_RestartUnit:
		return needResponder(func() outcome { return done(rsp.RestartUnit(ctx, b.RestartUnit.GetUnit())) })
	case *wardenv1.Command_RemoveSshKey:
		return needRemediator(func() outcome {
			return report(a.deps.Remediator.RemoveSSHKey(ctx, b.RemoveSshKey.GetUser(), b.RemoveSshKey.GetFingerprint()))
		})
	case *wardenv1.Command_RemoveJob:
		return needRemediator(func() outcome {
			return report(a.deps.Remediator.RemoveJob(ctx, b.RemoveJob.GetPath(), b.RemoveJob.GetSha256()))
		})
	case *wardenv1.Command_CollectSnapshot:
		return needResponder(func() outcome {
			snapshot, err := rsp.Snapshot(ctx)
			return outcome{output: snapshot, err: err}
		})
	case *wardenv1.Command_SetTraps:
		if a.deps.Traps == nil {
			return done(errUnavailable)
		}
		return done(a.deps.Traps.Set(ctx, b.SetTraps.GetTraps()))
	case *wardenv1.Command_SetAppSec:
		if a.deps.AppSec == nil {
			return done(errUnavailable)
		}
		note, err := a.deps.AppSec.Set(ctx, b.SetAppSec.GetMode())
		return report(map[string]string{"note": note}, err)
	case *wardenv1.Command_OpenSshTunnel:
		return done(a.openTunnel(ctx, b.OpenSshTunnel, j.link))
	case *wardenv1.Command_UpdateAgent:
		return a.updateAgent(ctx, cmd.GetId(), b.UpdateAgent)
	case *wardenv1.Command_UpdateTrust:
		return done(a.updateTrust(b.UpdateTrust))
	case *wardenv1.Command_AssumeLeadership:
		return done(a.setLeader(j.link.url))
	}
	return done(errors.New("unsupported command"))
}

// startCheck runs a check beside the worker: one can take ten minutes, and a
// firewall confirmation or an isolation must not wait for it.
func (a *Agent) startCheck(ctx context.Context, id, name string) {
	kind := "run_check"
	a.mu.Lock()
	busy := a.checking != ""
	if !busy {
		a.checking = id
	}
	a.mu.Unlock()
	if a.deps.Checks == nil || busy {
		err := errUnavailable
		if busy {
			err = check.ErrBusy
		} else {
			a.checkDone(id)
		}
		a.complete(id, kind, wardenv1.CommandResult_STATUS_FAILED, err.Error(), nil)
		return
	}
	if err := a.journal.detach(); err != nil {
		a.log.Error("record the running check", "error", err)
	}
	a.checks.Add(1)
	go func() {
		defer a.checks.Done()
		defer a.checkDone(id)
		cctx, cancel := context.WithTimeout(ctx, timeoutFor(kind))
		defer cancel()
		var out []byte
		err := guard(cctx, func(ctx context.Context) (err error) {
			out, err = a.deps.Checks.Run(ctx, name)
			return err
		}, a.log)
		if ctx.Err() != nil {
			return // the journal reports it after the restart
		}
		status, reason := wardenv1.CommandResult_STATUS_SUCCEEDED, ""
		var unknown *check.UnknownError
		switch {
		case errors.As(err, &unknown):
			// The name the hub sent stays out of the answer.
			status, reason, out = wardenv1.CommandResult_STATUS_FAILED, "unknown check", nil
		case err != nil:
			a.log.Warn("check failed", "error", err)
			status, reason, out = wardenv1.CommandResult_STATUS_FAILED, watch.Clean(err.Error(), maxReason), nil
		}
		a.complete(id, kind, status, reason, out)
	}()
}

func (a *Agent) checkDone(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.checking == id {
		a.checking = ""
	}
}

func (a *Agent) checkRunning(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.checking == id
}

// startUpdate installs packages beside the worker, as startCheck runs a check:
// it takes many minutes. The installation itself runs in a unit of its own and
// goes on if the agent stops.
func (a *Agent) startUpdate(ctx context.Context, id string, packages []string) {
	const kind = "update_packages"
	refused := func(err error) {
		a.complete(id, kind, wardenv1.CommandResult_STATUS_FAILED, watch.Clean(err.Error(), maxReason), nil)
	}
	if err := a.mayUpdate(ctx); err != nil {
		refused(err)
		return
	}
	a.mu.Lock()
	busy := a.updating != ""
	if !busy {
		a.updating = id
	}
	a.mu.Unlock()
	if busy {
		refused(remediate.ErrBusy)
		return
	}
	if err := a.journal.detach(); err != nil {
		a.log.Error("record the running update", "error", err)
	}
	a.checks.Add(1)
	go func() {
		defer a.checks.Done()
		defer a.updateDone(id)
		uctx, cancel := context.WithTimeout(ctx, timeoutFor(kind))
		defer cancel()
		var out []byte
		err := guard(uctx, func(ctx context.Context) error {
			res, err := a.deps.Remediator.UpdatePackages(ctx, packages)
			out, _ = json.Marshal(res) // strings only
			return err
		}, a.log)
		if ctx.Err() != nil {
			return // the journal reports it after the restart
		}
		status, reason := wardenv1.CommandResult_STATUS_SUCCEEDED, ""
		if err != nil {
			a.log.Warn("package update failed", "error", err)
			status, reason = wardenv1.CommandResult_STATUS_FAILED, watch.Clean(err.Error(), maxReason)
		}
		if len(out) > maxOutput {
			out = nil
		}
		a.complete(id, kind, status, reason, out)
	}()
}

// mayUpdate refuses an installation while something that must be able to roll
// back is under way: packages can restart sshd or the network.
func (a *Agent) mayUpdate(ctx context.Context) error {
	if a.deps.Remediator == nil || a.safe {
		return errUnavailable
	}
	if a.deps.Updater != nil {
		st, err := a.deps.Updater.State()
		if err != nil {
			return fmt.Errorf("read the agent update state: %w", err)
		}
		if st.Status == update.Pending {
			return errors.New("an agent update is in progress")
		}
	}
	if a.deps.Firewall != nil {
		st, err := a.deps.Firewall.Status(ctx)
		if err != nil {
			return fmt.Errorf("read the firewall state: %w", err)
		}
		if st.Pending {
			return errors.New("a firewall change awaits confirmation")
		}
	}
	return nil
}

func (a *Agent) updateDone(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.updating == id {
		a.updating = ""
	}
}

func (a *Agent) updateRunning(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.updating == id
}

// applyReport tells the person who is asked to keep a change what is known
// about it.
type applyReport struct {
	Deadline   time.Time `json:"deadline"`
	Checked    string    `json:"checked"`
	NotChecked string    `json:"not_checked"`
}

const notChecked = "no connection from outside was tried: confirming shows only that this server can still reach the hub. " +
	"Other firewalls, a provider's firewall, routing and sshd itself were not examined"

func checkedByApply(spec *wardenv1.FirewallSpec) string {
	if spec.GetMode() != wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE {
		return "nothing is dropped in observe mode"
	}
	return fmt.Sprintf("sshd listens on port %d, and the compiled rules accept new connections to it from every admin range",
		spec.GetProtected().GetSshPort())
}

func (a *Agent) applyFirewall(ctx context.Context, id string, cmd *wardenv1.ApplyFirewall) outcome {
	if a.deps.Updater != nil {
		if st, err := a.deps.Updater.State(); err == nil && st.Status == update.Pending {
			return done(errors.New("an agent update is in progress"))
		}
	}
	deadline, err := a.deps.Firewall.Apply(ctx, cmd)
	if err != nil {
		return done(err)
	}
	a.mu.Lock()
	a.applyDone = a.now()
	a.applied = &pendingApply{commandID: id, revision: cmd.GetSpec().GetRevision(), deadline: deadline}
	a.mu.Unlock()
	res := report(applyReport{Deadline: deadline, Checked: checkedByApply(cmd.GetSpec()), NotChecked: notChecked}, nil)
	res.status, res.redial = wardenv1.CommandResult_STATUS_AWAITING_CONFIRMATION, true
	return res
}

func (a *Agent) updateAgent(ctx context.Context, id string, cmd *wardenv1.UpdateAgent) outcome {
	if a.deps.Updater == nil {
		return done(errUnavailable)
	}
	if a.deps.Firewall != nil {
		st, err := a.deps.Firewall.Status(ctx)
		if err != nil {
			return done(err)
		}
		if st.Pending {
			return done(errors.New("a firewall change awaits confirmation"))
		}
	}
	err := a.deps.Updater.Install(ctx, update.Request{
		CommandID: id, Version: cmd.GetVersion(), URL: cmd.GetUrl(),
		SHA256: cmd.GetSha256(), Signature: cmd.GetReleaseSignature(),
	})
	if err != nil {
		return done(err)
	}
	return done(ErrRestart)
}

// updateTrust makes all of an approved change to what this agent trusts, or
// none of it.
func (a *Agent) updateTrust(cmd *wardenv1.UpdateTrust) error {
	change, err := a.id.planUpdate(cmd, a.now())
	if err != nil {
		return err
	}
	err = a.verifier.Update(cmd.GetRevokedKeyIds(), change.keys, func() error {
		return a.id.commit(change, a.cfg.SSHDir, a.own)
	})
	if err != nil {
		return err
	}
	a.connectHubs(change.urls)
	return nil
}

// installPrincipal lets certificates for user on this server log in. It does
// nothing unless the installer set the terminal up.
func (a *Agent) installPrincipal(user string) error {
	dir := filepath.Join(a.cfg.SSHDir, filepath.Base(sshprincipal.PrincipalsDir))
	if _, err := os.Stat(dir); err != nil {
		return nil
	}
	name, content, err := sshprincipal.File(a.id.serverID, user)
	if err != nil {
		return fmt.Errorf("principals file: %w", err)
	}
	path := filepath.Join(dir, filepath.Base(name))
	if old, err := readFile(path, 4096); err == nil && string(old) == string(content) {
		return nil
	}
	if err := a.own.Wrote(path, content, uint32(sshprincipal.FileMode)); err != nil {
		return err
	}
	return writeFile(path, content, sshprincipal.FileMode)
}
