package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/command"
	"warden/internal/hub/store"
)

// ErrOutOfOrder means a command was prepared before one that is already queued
// for the same server and key. The agent would refuse it, and because the
// sequence number is signed it has to be prepared and approved again.
var ErrOutOfOrder = errors.New("gateway: a newer command is already queued for this server")

// UnknownOutcome is the error recorded when an agent says it already accepted
// a command but its result was lost.
const UnknownOutcome = "unknown outcome: the agent accepted this command but the result was lost"

// automaticTTL is how long an automatic command waits for its server.
const automaticTTL = time.Hour

type doubt struct {
	serverID string
	since    time.Time
}

// Draft returns a command with its identity filled in and a sequence number
// allocated for keyID. The caller adds the body.
func (g *Gateway) Draft(ctx context.Context, keyID, serverID string, term uint64, ttl time.Duration) (*wardenv1.Command, error) {
	seq, err := g.store.AllocateSequence(ctx, keyID, serverID)
	if err != nil {
		return nil, fmt.Errorf("draft command: %w", err)
	}
	now := g.now()
	return &wardenv1.Command{
		Id: store.NewID(), ServerId: serverID, Sequence: seq, Term: term,
		IssuedAt: timestamppb.New(now), ExpiresAt: timestamppb.New(now.Add(ttl)),
	}, nil
}

// Dispatch signs an automatic command with the hub key and queues it. body sets
// the command's body. It returns the command ID.
func (g *Gateway) Dispatch(ctx context.Context, operationID, serverID, reason string, body func(*wardenv1.Command)) (string, error) {
	term, standby, err := g.Leadership(ctx)
	if err != nil {
		return "", err
	}
	if standby {
		return "", errors.New("gateway: a standby hub sends no commands")
	}
	g.queueMu.Lock()
	defer g.queueMu.Unlock()
	cmd, err := g.Draft(ctx, g.cfg.HubKey.KeyID(), serverID, term, automaticTTL)
	if err != nil {
		return "", err
	}
	cmd.Reason = reason
	body(cmd)
	if command.ClassOf(cmd) != wardenv1.CommandClass_COMMAND_CLASS_AUTOMATIC {
		return "", fmt.Errorf("dispatch: %s needs a person", command.Kind(cmd))
	}
	signed, err := g.cfg.HubKey.Sign(cmd)
	if err != nil {
		return "", fmt.Errorf("sign command: %w", err)
	}
	if err := g.enqueue(ctx, operationID, cmd, signed); err != nil {
		return "", err
	}
	g.wake(serverID)
	return cmd.GetId(), nil
}

func highWaterKey(keyID, serverID string) string { return "internal.seq." + keyID + "." + serverID }

func (g *Gateway) highWater(ctx context.Context, keyID, serverID string) (uint64, error) {
	b, err := g.store.Setting(ctx, highWaterKey(keyID, serverID))
	if errors.Is(err, store.ErrNotFound) {
		return 0, nil
	}
	var n uint64
	if err == nil {
		err = json.Unmarshal(b, &n)
	}
	if err != nil {
		return 0, fmt.Errorf("read queued sequence: %w", err)
	}
	return n, nil
}

// InOrder checks that commands signed by keyID could still be queued.
func (g *Gateway) InOrder(ctx context.Context, keyID string, cmds []*wardenv1.Command) error {
	for _, c := range cmds {
		high, err := g.highWater(ctx, keyID, c.GetServerId())
		if err != nil {
			return err
		}
		if c.GetSequence() <= high {
			return fmt.Errorf("%w: %s", ErrOutOfOrder, c.GetServerId())
		}
	}
	return nil
}

// Reserve claims the sequence numbers of signed commands that will be queued
// later, so that nothing older can get ahead of them.
func (g *Gateway) Reserve(ctx context.Context, keyID string, cmds []*wardenv1.Command) error {
	g.queueMu.Lock()
	defer g.queueMu.Unlock()
	if err := g.InOrder(ctx, keyID, cmds); err != nil {
		return err
	}
	for _, c := range cmds {
		if err := g.raise(ctx, keyID, c.GetServerId(), c.GetSequence()); err != nil {
			return err
		}
	}
	return nil
}

func (g *Gateway) raise(ctx context.Context, keyID, serverID string, seq uint64) error {
	high, err := g.highWater(ctx, keyID, serverID)
	if err != nil || seq <= high {
		return err
	}
	b, _ := json.Marshal(seq)
	if err := g.store.SetSetting(ctx, highWaterKey(keyID, serverID), b); err != nil {
		return fmt.Errorf("record queued sequence: %w", err)
	}
	return nil
}

// EnqueueReserved queues an approved command whose sequence was reserved.
func (g *Gateway) EnqueueReserved(ctx context.Context, operationID string, signed *wardenv1.SignedCommand) error {
	cmd := new(wardenv1.Command)
	if err := proto.Unmarshal(signed.GetPayload(), cmd); err != nil {
		return fmt.Errorf("decode signed command: %w", err)
	}
	g.queueMu.Lock()
	defer g.queueMu.Unlock()
	if err := g.enqueue(ctx, operationID, cmd, signed); err != nil {
		return err
	}
	g.wake(cmd.GetServerId())
	return nil
}

func (g *Gateway) enqueue(ctx context.Context, operationID string, cmd *wardenv1.Command, signed *wardenv1.SignedCommand) error {
	if err := g.store.EnqueueCommand(ctx, store.Command{
		ID: cmd.GetId(), OperationID: operationID, ServerID: cmd.GetServerId(), KeyID: signed.GetKeyId(),
		Sequence: cmd.GetSequence(), Term: cmd.GetTerm(), Kind: command.Kind(cmd),
		Payload: signed.GetPayload(), Signature: signed.GetSignature(), ExpiresAt: cmd.GetExpiresAt().AsTime(),
	}); err != nil {
		return fmt.Errorf("queue command: %w", err)
	}
	return g.raise(ctx, signed.GetKeyId(), cmd.GetServerId(), cmd.GetSequence())
}

// deliveryOrder merges the queues of the signing keys. Within one key the
// sequence order is kept, which the agent requires; across keys the older
// command goes first, the hub's on a tie.
func deliveryOrder(queued []store.Command, hubKey string) []store.Command {
	byKey := map[string][]store.Command{}
	var keys []string
	for _, c := range queued {
		if byKey[c.KeyID] == nil {
			keys = append(keys, c.KeyID)
		}
		byKey[c.KeyID] = append(byKey[c.KeyID], c)
	}
	slices.SortFunc(keys, func(a, b string) int {
		if (a == hubKey) != (b == hubKey) {
			if a == hubKey {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	})
	out := make([]store.Command, 0, len(queued))
	for len(out) < len(queued) {
		best := ""
		for _, k := range keys {
			if len(byKey[k]) > 0 && (best == "" || byKey[k][0].CreatedAt.Before(byKey[best][0].CreatedAt)) {
				best = k
			}
		}
		out = append(out, byKey[best][0])
		byKey[best] = byKey[best][1:]
	}
	return out
}

var resultStatus = map[wardenv1.CommandResult_Status]string{
	wardenv1.CommandResult_STATUS_SUCCEEDED:             store.CommandSucceeded,
	wardenv1.CommandResult_STATUS_FAILED:                store.CommandFailed,
	wardenv1.CommandResult_STATUS_REJECTED:              store.CommandRejected,
	wardenv1.CommandResult_STATUS_ROLLED_BACK:           store.CommandRolledBack,
	wardenv1.CommandResult_STATUS_AWAITING_CONFIRMATION: store.CommandAwaitingConfirmation,
}

// complete records an agent's answer. serverID comes from its certificate.
func (g *Gateway) complete(ctx context.Context, serverID string, r *wardenv1.CommandResult) {
	cmd, err := g.store.Command(ctx, r.GetCommandId())
	if err != nil || cmd.ServerID != serverID {
		g.log.Warn("result for an unknown command", "server_id", serverID)
		return
	}
	status := resultStatus[r.GetStatus()]
	if status == "" {
		return
	}
	// Agents repeat results until a connection has lasted, so one already
	// recorded changes nothing and tells nobody.
	switch cmd.Status {
	case store.CommandQueued, store.CommandSent, store.CommandAwaitingConfirmation:
		if cmd.Status == status {
			return
		}
	default:
		return
	}
	// The command was delivered before, so the agent ran it or is running it.
	// Its real answer may still be on the way.
	if status == store.CommandRejected && strings.Contains(r.GetError(), command.ErrReplayed.Error()) {
		g.mu.Lock()
		if _, ok := g.doubtful[cmd.ID]; !ok && len(g.doubtful) < 10000 {
			g.doubtful[cmd.ID] = doubt{serverID, g.now()}
		}
		g.mu.Unlock()
		return
	}
	reason := r.GetError()
	if status == store.CommandRejected && g.alreadyLed(ctx, serverID, cmd.Payload) {
		status, reason = store.CommandSucceeded, ""
	}
	output := r.GetOutput()
	if len(output) > 256<<10 {
		output = nil
	}
	if err := g.store.CompleteCommand(ctx, serverID, cmd.ID, status, reason, output); err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			g.log.Error("record command result", "server_id", serverID, "error", err)
		}
		return
	}
	g.mu.Lock()
	delete(g.doubtful, cmd.ID)
	g.mu.Unlock()
	g.banCounts(ctx, serverID, output)
	if status == store.CommandSucceeded {
		accepted := new(wardenv1.Command)
		if proto.Unmarshal(cmd.Payload, accepted) == nil && accepted.GetAssumeLeadership() != nil {
			g.saveState(ctx, serverID, StateAgentTerm, accepted.GetTerm())
			g.changed("server", serverID)
		}
	}
	if cmd.OperationID != "" {
		g.changed("operation", cmd.OperationID)
		g.report(ctx, cmd.OperationID, serverID)
	}
}

// alreadyLed says a refused assume_leadership asked for what the server had
// already accepted: the takeover's own command and a later approval can both be
// queued for a server that was off, and only the first is taken.
func (g *Gateway) alreadyLed(ctx context.Context, serverID string, payload []byte) bool {
	c := new(wardenv1.Command)
	if proto.Unmarshal(payload, c) != nil || c.GetAssumeLeadership() == nil {
		return false
	}
	raw, _, err := g.store.ServerState(ctx, serverID, StateAgentTerm)
	var accepted uint64
	return err == nil && json.Unmarshal(raw, &accepted) == nil && accepted == c.GetTerm()
}

// settle gives up waiting for the results behind "sequence already used".
func (g *Gateway) settle(ctx context.Context) error {
	g.mu.Lock()
	due := map[string]string{}
	for id, d := range g.doubtful {
		if g.now().Sub(d.since) >= g.cfg.ReplayGrace {
			due[id] = d.serverID
			delete(g.doubtful, id)
		}
	}
	g.mu.Unlock()
	for id, serverID := range due {
		err := g.store.CompleteCommand(ctx, serverID, id, store.CommandFailed, UnknownOutcome, nil)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("record unknown outcome: %w", err)
		}
		if cmd, err := g.store.Command(ctx, id); err == nil && cmd.OperationID != "" {
			g.report(ctx, cmd.OperationID, serverID)
		}
	}
	return nil
}
