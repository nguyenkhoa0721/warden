package ops

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/gateway"
	"warden/internal/hub/store"
)

// confirmMargin ends the hub's countdown before the agents' own.
const confirmMargin = 5 * time.Second

const skippedMessage = "not run because an earlier step failed"

// opState is what the hub needs to carry an operation on, across restarts.
type opState struct {
	Action  string `json:"action"`
	ActorID string `json:"actor_id"`
	Actor   string `json:"actor"`
	Confirm bool   `json:"confirm"`
	Effect  effect `json:"effect"`
	// UndoneBy says who or what rolled the change back.
	UndoneBy string       `json:"undone_by,omitempty"`
	Stages   [][]opServer `json:"stages"`
	// Released counts the stages already queued.
	Released int                  `json:"released"`
	Deadline time.Time            `json:"deadline"`
	Snapshot map[string]*evidence `json:"snapshot,omitempty"`
}

// nameServers gives each server of an operation its name, where it still has
// one.
func (s *Service) nameServers(ctx context.Context, list []OperationServer) {
	for i := range list {
		if v, err := s.store.Server(ctx, list[i].ServerID); err == nil {
			list[i].ServerName = v.Name
		}
	}
}

// operationDetail is what an operation does and where, for a person to read.
func (s *Service) operationDetail(ctx context.Context, st *opState) string {
	var ids []string
	for _, stage := range st.Stages {
		for _, v := range stage {
			ids = append(ids, v.ServerID)
		}
	}
	if len(ids) == 0 {
		return st.Action
	}
	return st.Action + " on " + s.gw.Named(ctx, strings.Join(ids, ","))
}

type opServer struct {
	ServerID   string      `json:"server_id"`
	Commands   []opCommand `json:"commands"`
	ConfirmID  string      `json:"confirm_id,omitempty"`
	RollbackID string      `json:"rollback_id,omitempty"`
	Status     string      `json:"status"`
	Error      string      `json:"error,omitempty"`
}

type opCommand struct {
	ID     string `json:"id"`
	Signed []byte `json:"signed,omitempty"` // a serialized SignedCommand not yet queued
}

type evidence struct {
	CommandID   string `json:"command_id"`
	IsolationID string `json:"isolation_id"`
}

func stateKey(operationID string) string { return "internal.op." + operationID }

func (s *Service) loadState(ctx context.Context, id string) (*opState, error) {
	raw, err := s.store.Secret(ctx, stateKey(id))
	if err != nil {
		return nil, err
	}
	st := new(opState)
	if err := json.Unmarshal(raw, st); err != nil {
		return nil, fmt.Errorf("read operation state: %w", err)
	}
	return st, nil
}

func (s *Service) saveState(ctx context.Context, id string, st *opState) error {
	raw, err := json.Marshal(st)
	if err == nil {
		err = s.store.SetSecret(ctx, stateKey(id), raw)
	}
	if err != nil {
		return fmt.Errorf("store operation state: %w", err)
	}
	return nil
}

// createOperation records an operation and its state.
func (s *Service) createOperation(ctx context.Context, id, summary string, st *opState) error {
	op := store.Operation{ID: id, Action: st.Action, Summary: summary, Actor: st.Actor, Status: store.OpRunning}
	seen := map[string]bool{}
	for _, stage := range st.Stages {
		for _, v := range stage {
			if !seen[v.ServerID] {
				seen[v.ServerID] = true
				op.Servers = append(op.Servers, store.OperationServer{ServerID: v.ServerID, Status: store.CommandQueued})
			}
		}
	}
	if _, err := s.store.CreateOperation(ctx, op); err != nil {
		return fmt.Errorf("create operation: %w", lookup(err))
	}
	return s.saveState(ctx, id, st)
}

// execute queues an approved plan. The caller holds s.opMu.
func (s *Service) execute(ctx context.Context, a Actor, id string, p *plan, signed []*wardenv1.SignedCommand) error {
	st := &opState{Action: p.Action, ActorID: a.ID, Actor: a.label(), Confirm: p.Confirm, Effect: p.Effect}
	for _, stage := range p.Stages {
		var servers []opServer
		for _, v := range stage {
			entry := opServer{ServerID: v.ServerID, Status: store.CommandQueued}
			for _, i := range v.Commands {
				raw, err := encode.Marshal(signed[i])
				if err != nil {
					return fmt.Errorf("encode signed command: %w", err)
				}
				entry.Commands = append(entry.Commands, opCommand{ID: p.commands[i].GetId(), Signed: raw})
			}
			servers = append(servers, entry)
		}
		st.Stages = append(st.Stages, servers)
	}
	// Nothing older may get ahead of a stage that is still held back.
	if err := s.gw.Reserve(ctx, p.KeyID, p.commands); err != nil {
		return err
	}
	if err := s.createOperation(ctx, id, p.Summary, st); err != nil {
		return err
	}
	if err := s.begin(ctx, a, id, p, st); err != nil {
		return err
	}
	if err := s.release(ctx, id, st); err != nil {
		return err
	}
	return s.saveState(ctx, id, st)
}

// begin records what holds as soon as a change is approved.
func (s *Service) begin(ctx context.Context, a Actor, id string, p *plan, st *opState) error {
	e := p.Effect
	if e.HoldFreeze != "" {
		if err := s.gw.HoldAutoFreeze(ctx, e.HoldFreeze); err != nil {
			return err
		}
	}
	if e.SetAllow {
		if err := s.store.SetAllowlist(ctx, e.Allowlist, a.label()); err != nil {
			return fmt.Errorf("store allowlist: %w", err)
		}
	}
	if e.Route != nil {
		if err := s.store.SetMeshRoute(ctx, e.Route.A, e.Route.B, e.Route.Route, e.Route.Relays); err != nil {
			return fmt.Errorf("store route: %w", lookup(err))
		}
	}
	if e.TrapsServer != "" {
		if err := s.store.SetTraps(ctx, e.TrapsServer, p.traps); err != nil {
			return fmt.Errorf("store traps: %w", lookup(err))
		}
	}
	if err := s.banSent(ctx, st); err != nil {
		return err
	}
	for _, serverID := range e.Isolate {
		iso, err := s.store.StartIsolation(ctx, serverID, a.label(), e.Reason)
		if err != nil {
			return fmt.Errorf("record isolation: %w", lookup(err))
		}
		s.gw.CloseTunnels(serverID)
		// Queued first, so the state before the cut is what gets collected.
		cmd, err := s.gw.Dispatch(ctx, id, serverID, "evidence before isolation", func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_CollectSnapshot{CollectSnapshot: &wardenv1.CollectSnapshot{}}
		})
		if err != nil {
			s.log.Error("queue evidence collection", "server_id", serverID, "error", err)
			continue
		}
		if st.Snapshot == nil {
			st.Snapshot = map[string]*evidence{}
		}
		st.Snapshot[serverID] = &evidence{cmd, iso.ID}
		s.changed("server", serverID)
	}
	return nil
}

// release queues the next stage.
func (s *Service) release(ctx context.Context, id string, st *opState) error {
	if st.Released >= len(st.Stages) {
		return nil
	}
	stage := st.Stages[st.Released]
	st.Released++
	for i := range stage {
		for n := range stage[i].Commands {
			signed := new(wardenv1.SignedCommand)
			if err := proto.Unmarshal(stage[i].Commands[n].Signed, signed); err != nil {
				return fmt.Errorf("decode signed command: %w", err)
			}
			if err := s.gw.EnqueueReserved(ctx, id, signed); err != nil {
				s.log.Error("queue approved command", "server_id", stage[i].ServerID, "error", err)
				stage[i].Status, stage[i].Error = store.CommandFailed, "could not queue the command"
				break
			}
			stage[i].Commands[n].Signed = nil
		}
	}
	return nil
}

func terminalStatus(status string) bool {
	return status == store.CommandSucceeded || status == store.CommandFailed || status == store.CommandRolledBack
}

// serverStatus reads what became of one server's commands.
func (s *Service) serverStatus(ctx context.Context, v *opServer) error {
	if terminalStatus(v.Status) {
		return nil
	}
	follow := v.ConfirmID
	if v.RollbackID != "" {
		follow = v.RollbackID
	}
	succeeded, awaiting := 0, false
	for _, c := range v.Commands {
		cmd, err := s.store.Command(ctx, c.ID)
		if err != nil {
			return lookup(err)
		}
		switch cmd.Status {
		case store.CommandSucceeded:
			succeeded++
		case store.CommandAwaitingConfirmation:
			awaiting = true
		case store.CommandRolledBack:
			v.Status, v.Error = store.CommandRolledBack, clean(cmd.Error, 300)
			return nil
		case store.CommandFailed, store.CommandRejected, store.CommandExpired:
			if cmd.Error == gateway.UnknownOutcome && s.pendingOnServer(ctx, v.ServerID, cmd) {
				awaiting = true
				continue
			}
			v.Status, v.Error = store.CommandFailed, clean(cmd.Error, 300)
			if cmd.Status == store.CommandExpired {
				v.Error = "the command expired before the server received it"
			}
			return nil
		}
	}
	if follow != "" {
		cmd, err := s.store.Command(ctx, follow)
		if err != nil {
			return lookup(err)
		}
		switch {
		case cmd.Status == store.CommandSucceeded && follow == v.ConfirmID:
			v.Status = store.CommandSucceeded
		case cmd.Status == store.CommandSucceeded:
			v.Status = store.CommandRolledBack
		case cmd.Status == store.CommandFailed || cmd.Status == store.CommandRejected || cmd.Status == store.CommandExpired:
			// Unconfirmed changes undo themselves on the server.
			v.Status, v.Error = store.CommandRolledBack, clean(cmd.Error, 300)
		default:
			v.Status = store.CommandSent
		}
		return nil
	}
	switch {
	case awaiting:
		v.Status = store.CommandAwaitingConfirmation
	case succeeded == len(v.Commands):
		v.Status = store.CommandSucceeded
	}
	return nil
}

// pendingOnServer says the server reports this very ruleset as waiting to be
// kept, although the command's result was lost.
func (s *Service) pendingOnServer(ctx context.Context, serverID string, cmd store.Command) bool {
	c := new(wardenv1.Command)
	if proto.Unmarshal(cmd.Payload, c) != nil || c.GetApplyFirewall() == nil {
		return false
	}
	list, err := s.store.ServerFirewalls(ctx)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(list, func(f store.ServerFirewall) bool {
		return f.ServerID == serverID && f.Pending && f.Revision == c.GetApplyFirewall().GetSpec().GetRevision()
	})
}

// onResult is called by the gateway when an agent answered.
func (s *Service) onResult(ctx context.Context, operationID, _ string) {
	if operationID == "" {
		return
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if err := s.reconcile(ctx, operationID); err != nil {
		s.log.Error("advance operation", "operation_id", operationID, "error", err)
	}
}

// Tick advances operations whose commands or deadlines changed.
func (s *Service) Tick(ctx context.Context) error {
	if err := s.writable(ctx); errors.Is(err, ErrStandby) {
		return nil
	} else if err != nil {
		return err
	}
	s.expireTerminals()
	s.opMu.Lock()
	defer s.opMu.Unlock()
	ops, err := s.store.UnfinishedOperations(ctx)
	if err != nil {
		return fmt.Errorf("list operations: %w", err)
	}
	var errs []error
	for _, op := range ops {
		errs = append(errs, s.reconcile(ctx, op.ID))
	}
	return errors.Join(errs...)
}

// reconcile moves an operation as far as its commands allow. The caller holds
// s.opMu.
func (s *Service) reconcile(ctx context.Context, id string) error {
	op, err := s.store.Operation(ctx, id)
	if err != nil {
		return lookup(err)
	}
	st, err := s.loadState(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	s.collectEvidence(ctx, st)
	if op.Status != store.OpRunning && op.Status != store.OpAwaitingConfirmation {
		return nil
	}
	expired := !st.Deadline.IsZero() && !s.now().Before(st.Deadline)
	failed, busy, awaiting := false, false, false
	for i := range st.Released {
		for n := range st.Stages[i] {
			v := &st.Stages[i][n]
			before := v.Status
			if err := s.serverStatus(ctx, v); err != nil {
				return err
			}
			if v.Status == store.CommandAwaitingConfirmation && expired {
				v.Status, v.Error = store.CommandRolledBack, "confirmation timed out, the agent rolled back"
				if st.UndoneBy == "" {
					st.UndoneBy = "confirmation timed out"
				}
			}
			if v.Status != before && v.Status == store.CommandSucceeded {
				if err := s.kept(ctx, st, v.ServerID); err != nil {
					return err
				}
			}
			switch v.Status {
			case store.CommandFailed, store.CommandRolledBack:
				failed = true
			case store.CommandAwaitingConfirmation:
				awaiting = true
			case store.CommandSucceeded:
			default:
				busy = true
			}
		}
	}
	// A change with stages or confirmations stops at the first failure. A
	// single-stage one (bans, isolation) lets the other servers finish.
	stop := failed && (st.Confirm || len(st.Stages) > 1)
	if stop {
		for i := st.Released; i < len(st.Stages); i++ {
			for n := range st.Stages[i] {
				st.Stages[i][n].Status, st.Stages[i][n].Error = store.CommandFailed, skippedMessage
				st.Stages[i][n].Commands = nil
			}
		}
		st.Released = len(st.Stages)
	}
	status := store.OpRunning
	switch {
	case awaiting:
		if st.Deadline.IsZero() {
			st.Deadline = s.now().Add(s.cfg.ConfirmWithin - confirmMargin)
		}
		status = store.OpAwaitingConfirmation
	case !busy && st.Released < len(st.Stages):
		st.Deadline = time.Time{}
		if err := s.release(ctx, id, st); err != nil {
			return err
		}
	case !busy:
		status = finalStatus(st)
	}
	for _, stage := range st.Stages {
		for _, v := range stage {
			if err := s.store.SetOperationServer(ctx, id, store.OperationServer{ServerID: v.ServerID, Status: v.Status, Error: v.Error}); err != nil {
				return fmt.Errorf("store operation result: %w", lookup(err))
			}
		}
	}
	confirmBy := time.Time{}
	if status == store.OpAwaitingConfirmation {
		confirmBy = st.Deadline
	}
	if status == store.OpSucceeded {
		if err := s.finish(ctx, st); err != nil {
			return err
		}
	}
	if err := s.saveState(ctx, id, st); err != nil {
		return err
	}
	if status != op.Status || !confirmBy.Equal(op.ConfirmBy) {
		if err := s.store.SetOperationStatus(ctx, id, status, confirmBy); err != nil {
			return fmt.Errorf("store operation status: %w", lookup(err))
		}
		if status != store.OpRunning && status != store.OpAwaitingConfirmation {
			if err := s.audit(ctx, Actor{}, "operation."+status, id, s.operationDetail(ctx, st)); err != nil {
				return err
			}
		}
	}
	s.changed("operation", id)
	return nil
}

func finalStatus(st *opState) string {
	var ok, failed, back int
	for _, stage := range st.Stages {
		for _, v := range stage {
			switch v.Status {
			case store.CommandSucceeded:
				ok++
			case store.CommandRolledBack:
				back++
			default:
				failed++
			}
		}
	}
	switch {
	case failed+back == 0:
		return store.OpSucceeded
	case ok > 0:
		return store.OpPartial
	case back > 0:
		return store.OpRolledBack
	}
	return store.OpFailed
}

// kept records what one server now does.
func (s *Service) kept(ctx context.Context, st *opState, serverID string) error {
	e := st.Effect
	if err := s.banKept(ctx, e, serverID); err != nil {
		return err
	}
	if e.Policy != nil {
		if mode := e.Policy.Modes[serverID]; mode != "" {
			if err := s.store.SetFirewallMode(ctx, serverID, mode); err != nil {
				return fmt.Errorf("store firewall mode: %w", lookup(err))
			}
			s.changed("server", serverID)
		}
	}
	if e.TrustHub != "" {
		raw, _ := json.Marshal(e.TrustHub)
		if err := s.store.SetServerState(ctx, serverID, gateway.StateTrustedHub, raw); err != nil {
			return fmt.Errorf("record trusted hub: %w", lookup(err))
		}
	}
	if e.AppSec != "" {
		raw, _ := json.Marshal(e.AppSec)
		if err := s.store.SetServerState(ctx, serverID, "appsec", raw); err != nil {
			return fmt.Errorf("store appsec mode: %w", lookup(err))
		}
		s.changed("server", serverID)
	}
	if len(e.Blocked) > 0 {
		if err := s.recordBlocked(ctx, serverID, e.Blocked); err != nil {
			return err
		}
	}
	if slices.Contains(e.Release, serverID) {
		if err := s.store.ReleaseIsolation(ctx, serverID, st.Actor, e.Reason); err != nil && !errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("record release: %w", lookup(err))
		}
		s.changed("server", serverID)
	}
	return nil
}

// finish records what holds once every server kept the change.
func (s *Service) finish(ctx context.Context, st *opState) error {
	if r := st.Effect.Relay; r != nil {
		if err := s.store.SetRelay(ctx, *r); err != nil {
			return fmt.Errorf("store relay: %w", lookup(err))
		}
		s.changed("server", r.ServerID)
	}
	p := st.Effect.Policy
	if p == nil {
		return nil
	}
	if p.Save {
		if _, err := s.store.SavePolicy(ctx, p.Expected, p.Rules, st.Actor, st.Action); err != nil {
			return fmt.Errorf("save policy: %w", lookup(err))
		}
	}
	if p.OpenRule != "" {
		if err := s.store.OpenPath(ctx, p.OpenRule, p.OpenOld); err != nil {
			return fmt.Errorf("record path: %w", lookup(err))
		}
	}
	if p.CloseRule != "" {
		if err := s.store.ClosePath(ctx, p.CloseRule); err != nil {
			return fmt.Errorf("close path: %w", lookup(err))
		}
	}
	return nil
}

// collectEvidence keeps the snapshot taken before an isolation.
func (s *Service) collectEvidence(ctx context.Context, st *opState) {
	for serverID, e := range st.Snapshot {
		cmd, err := s.store.Command(ctx, e.CommandID)
		if err != nil || cmd.Status != store.CommandSucceeded || len(cmd.Output) == 0 {
			continue
		}
		// Snapshots hold process arguments and the like, so they are kept
		// encrypted.
		key := "internal.evidence." + e.IsolationID
		sum := sha256.Sum256(cmd.Output)
		err = s.store.SetSecret(ctx, key, cmd.Output)
		if err == nil {
			err = s.store.SetIsolationEvidence(ctx, e.IsolationID, key, hex.EncodeToString(sum[:]))
		}
		if err != nil {
			s.log.Error("store evidence", "server_id", serverID, "error", err)
			continue
		}
		delete(st.Snapshot, serverID)
	}
}

// states returns the state of every unfinished operation.
func (s *Service) states(ctx context.Context) ([]*opState, error) {
	ops, err := s.store.UnfinishedOperations(ctx)
	if err != nil {
		return nil, fmt.Errorf("list operations: %w", err)
	}
	var out []*opState
	for _, op := range ops {
		st, err := s.loadState(ctx, op.ID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, nil
}

// exclusive are the updates that may not overlap a firewall change, nor each
// other.
func exclusive(action string) bool { return action == "agent.update" || action == "packages.update" }

func (s *Service) rolloutRunning(ctx context.Context) (bool, error) {
	list, err := s.states(ctx)
	return slices.ContainsFunc(list, func(st *opState) bool { return st.Confirm || exclusive(st.Action) }), err
}

// heldServers are those waiting for a later stage.
func (s *Service) heldServers(ctx context.Context) (map[string]bool, error) {
	list, err := s.states(ctx)
	out := map[string]bool{}
	for _, st := range list {
		for i := st.Released; i < len(st.Stages); i++ {
			for _, v := range st.Stages[i] {
				out[v.ServerID] = true
			}
		}
	}
	return out, err
}

func operationView(op store.Operation) Operation {
	out := Operation{ID: op.ID, Status: op.Status, Servers: []OperationServer{}}
	for _, v := range op.Servers {
		out.Servers = append(out.Servers, OperationServer{ServerID: v.ServerID, Status: v.Status, Error: v.Error})
	}
	if op.Status == store.OpAwaitingConfirmation && !op.ConfirmBy.IsZero() {
		out.ConfirmBy = &op.ConfirmBy
	}
	return out
}

// scopedOperation hides the servers an AI client may not see.
func scopedOperation(a Actor, op store.Operation) (Operation, bool) {
	op.Servers = slices.DeleteFunc(slices.Clone(op.Servers), func(v store.OperationServer) bool { return !a.sees(v.ServerID) })
	return operationView(op), !a.scoped() || len(op.Servers) > 0
}

// Operations lists operations with any of the statuses, newest first.
func (s *Service) Operations(ctx context.Context, a Actor, statuses []string, p store.PageRequest) (List[Operation], error) {
	out := List[Operation]{Items: []Operation{}}
	if err := reader(a, "get_security_posture"); err != nil {
		return out, err
	}
	page, err := s.store.Operations(ctx, statuses, p)
	if err != nil {
		return out, lookup(err)
	}
	for _, op := range page.Items {
		if v, ok := scopedOperation(a, op); ok {
			s.nameServers(ctx, v.Servers)
			out.Items = append(out.Items, v)
		}
	}
	out.NextCursor = page.NextCursor
	return out, nil
}

// Operation returns one operation.
func (s *Service) Operation(ctx context.Context, a Actor, id string) (Operation, error) {
	if err := reader(a, "get_security_posture"); err != nil {
		return Operation{}, err
	}
	op, err := s.store.Operation(ctx, id)
	if err != nil {
		return Operation{}, lookup(err)
	}
	v, ok := scopedOperation(a, op)
	if !ok {
		return Operation{}, ErrNotFound
	}
	s.nameServers(ctx, v.Servers)
	return v, nil
}

// ConfirmOperation keeps a firewall change.
func (s *Service) ConfirmOperation(ctx context.Context, a Actor, id string) error {
	return s.decide(ctx, a, id, true)
}

// RollbackOperation undoes a firewall change that awaits confirmation.
func (s *Service) RollbackOperation(ctx context.Context, a Actor, id string) error {
	return s.decide(ctx, a, id, false)
}

func (s *Service) decide(ctx context.Context, a Actor, id string, keep bool) error {
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return err
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if err := s.reconcile(ctx, id); err != nil {
		return err
	}
	op, err := s.store.Operation(ctx, id)
	if err != nil {
		return lookup(err)
	}
	if op.Status != store.OpAwaitingConfirmation {
		return conflict("No change is waiting for confirmation")
	}
	st, err := s.loadState(ctx, id)
	if err != nil {
		return lookup(err)
	}
	action := "operation.rollback"
	if keep {
		action = "operation.confirm"
	}
	if err := s.audit(ctx, a, action, id, s.operationDetail(ctx, st)); err != nil {
		return err
	}
	if !keep {
		st.UndoneBy = a.label()
	}
	for i := range st.Released {
		for n := range st.Stages[i] {
			v := &st.Stages[i][n]
			if v.Status != store.CommandAwaitingConfirmation {
				continue
			}
			revision, err := s.revision(ctx, v)
			if err != nil {
				return err
			}
			cmd, err := s.gw.Dispatch(ctx, id, v.ServerID, action, func(c *wardenv1.Command) {
				if keep {
					c.Body = &wardenv1.Command_ConfirmFirewall{ConfirmFirewall: &wardenv1.ConfirmFirewall{Revision: revision}}
				} else {
					c.Body = &wardenv1.Command_RollbackFirewall{RollbackFirewall: &wardenv1.RollbackFirewall{Revision: revision}}
				}
			})
			if err != nil {
				return fmt.Errorf("queue %s: %w", action, err)
			}
			if keep {
				v.ConfirmID = cmd
			} else {
				v.RollbackID = cmd
			}
			v.Status = store.CommandSent
		}
	}
	st.Deadline = time.Time{}
	if err := s.saveState(ctx, id, st); err != nil {
		return err
	}
	return s.reconcile(ctx, id)
}

func (s *Service) revision(ctx context.Context, v *opServer) (uint64, error) {
	for _, c := range v.Commands {
		cmd, err := s.store.Command(ctx, c.ID)
		if err != nil {
			return 0, lookup(err)
		}
		m := new(wardenv1.Command)
		if err := proto.Unmarshal(cmd.Payload, m); err != nil {
			return 0, fmt.Errorf("decode command: %w", err)
		}
		if m.GetApplyFirewall() != nil {
			return m.GetApplyFirewall().GetSpec().GetRevision(), nil
		}
	}
	return 0, conflict("This change does not need confirmation")
}

// automatic runs one command the hub may sign itself, as an operation.
func (s *Service) automatic(ctx context.Context, a Actor, action, summary, serverID, reason string, body func(*wardenv1.Command)) (string, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	id := store.NewID()
	st := &opState{Action: action, ActorID: a.ID, Actor: a.label(), Released: 1,
		Stages: [][]opServer{{{ServerID: serverID, Status: store.CommandQueued}}}}
	if err := s.createOperation(ctx, id, summary, st); err != nil {
		return "", err
	}
	cmd, err := s.gw.Dispatch(ctx, id, serverID, reason, body)
	if err != nil {
		return "", fmt.Errorf("queue %s: %w", action, err)
	}
	st.Stages[0][0].Commands = []opCommand{{ID: cmd}}
	return id, s.saveState(ctx, id, st)
}

// DeliverTakeover queues the approved leadership commands on the promoted hub
// and writes the audit entry the standby could not.
func (s *Service) DeliverTakeover(ctx context.Context, approvedBy, operationID string, signed []*wardenv1.SignedCommand) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	st := &opState{Action: "hub.takeover", Actor: approvedBy, Released: 1, Stages: [][]opServer{nil}}
	var commands []*wardenv1.Command
	for _, c := range signed {
		m := new(wardenv1.Command)
		if err := proto.Unmarshal(c.GetPayload(), m); err != nil || m.GetAssumeLeadership() == nil {
			return errors.New("deliver takeover: not a leadership command")
		}
		commands = append(commands, m)
		st.Stages[0] = append(st.Stages[0], opServer{ServerID: m.GetServerId(), Status: store.CommandQueued,
			Commands: []opCommand{{ID: m.GetId()}}})
	}
	if len(commands) == 0 {
		return ErrInvalid
	}
	term := commands[0].GetTerm()
	if err := s.store.AdvanceTerm(ctx, term, s.gw.HubID()); err != nil {
		if held, _, terr := s.store.Term(ctx); terr != nil || held != term {
			return fmt.Errorf("record term: %w", lookup(err))
		}
	}
	// Everything issued from now on must be newer than these.
	if err := s.store.RaiseSequenceFloor(ctx, commands[0].GetSequence()); err != nil {
		return fmt.Errorf("raise sequence floor: %w", lookup(err))
	}
	if err := s.createOperation(ctx, operationID, "Take over the primary hub role", st); err != nil {
		return err
	}
	for _, c := range signed {
		if err := s.gw.EnqueueReserved(ctx, operationID, c); err != nil {
			return fmt.Errorf("queue leadership command: %w", err)
		}
	}
	return s.audit(ctx, Actor{Kind: KindUser, Name: approvedBy}, "hub.takeover", s.gw.HubID(), fmt.Sprintf("term %d", term))
}
