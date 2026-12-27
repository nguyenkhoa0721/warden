package ops

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/gateway"
	"warden/internal/hub/store"
	"warden/internal/policy"
	"warden/internal/signer"
)

// heldTakeover keeps a standby's approval in memory: its database is read-only.
type heldTakeover struct {
	userID, user string
	payloads     [][]byte
	expires      time.Time
}

var encode = proto.MarshalOptions{Deterministic: true}

// PrepareApproval works out a change and what a person must sign for it. The
// bytes stored here are the ones signed and sent; nothing rebuilds them.
func (s *Service) PrepareApproval(ctx context.Context, a Actor, req PrepareRequest) (Approval, error) {
	if err := person(a, store.RoleViewer); err != nil {
		return Approval{}, err
	}
	if req.Action == "hub.takeover" {
		return s.prepareTakeover(ctx, a, req)
	}
	if err := s.writable(ctx); err != nil {
		return Approval{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	action, params, reason, proposalID := req.Action, req.Params, req.Reason, ""
	if action == "proposal.approve" {
		var p struct {
			ProposalID string `json:"proposal_id"`
		}
		if err := decode(params, &p); err != nil {
			return Approval{}, err
		}
		proposal, err := s.pendingProposal(ctx, p.ProposalID)
		if err != nil {
			return Approval{}, err
		}
		action, params, reason, proposalID = proposal.Action, proposal.Params, proposal.Reason, proposal.ID
		if manualActions[action] != "" {
			return Approval{}, invalid("This proposal must be done by hand on the server")
		}
	}
	build := builders[action]
	if build == nil {
		return Approval{}, invalid("No such action")
	}
	if err := person(a, roleFor(action)); err != nil {
		return Approval{}, err
	}
	b, err := s.newBuilder(ctx, a, action, reason)
	if err != nil {
		return Approval{}, lookup(err)
	}
	b.plan.ProposalID = proposalID
	if err := build(b, params); err != nil {
		return Approval{}, lookup(err)
	}
	return s.storeApproval(ctx, a, req, b.plan)
}

// storeApproval keeps a plan and returns what the browser needs to sign it.
func (s *Service) storeApproval(ctx context.Context, a Actor, req PrepareRequest, p *plan) (Approval, error) {
	var box sealed
	var challenge [32]byte
	var err error
	switch {
	case p.Change != nil:
		// The signer hashes what it receives, so hash what survives storage.
		var round signer.Change
		if err = roundTrip(p.Change, &round); err == nil {
			p.Change = &round
			challenge = signer.ChangeChallenge(round)
		}
	default:
		for _, c := range p.commands {
			raw, err := encode.Marshal(c)
			if err != nil {
				return Approval{}, fmt.Errorf("encode command: %w", err)
			}
			box.Payloads = append(box.Payloads, raw)
		}
		box.Traps = p.traps
		if p.SSH != nil {
			p.SSH.TunnelPayload = box.Payloads[0]
			challenge = signer.SSHChallenge(*p.SSH)
		} else {
			challenge = signer.ApprovalChallenge(box.Payloads)
		}
	}
	if err != nil {
		return Approval{}, fmt.Errorf("encode change: %w", err)
	}
	payload, err := json.Marshal(box)
	if err != nil {
		return Approval{}, fmt.Errorf("encode approval: %w", err)
	}
	details, err := json.Marshal(p)
	if err != nil {
		return Approval{}, fmt.Errorf("encode plan: %w", err)
	}
	options, err := s.assertionOptions(ctx, a.ID, challenge[:])
	if err != nil {
		return Approval{}, err
	}
	expires := s.now().Add(approvalTTL)
	sum := sha256.Sum256(payload)
	pending, err := s.store.PendingApprovals(ctx, a.ID)
	if err != nil {
		return Approval{}, lookup(err)
	}
	if pending >= maxPendingApprovals {
		return Approval{}, &Error{Code: CodeRateLimited, Message: "Too many approval requests are pending, wait a few minutes"}
	}
	stored, err := s.store.CreateApproval(ctx, store.Approval{
		UserID: a.ID, Action: req.Action, Params: req.Params, Reason: clean(req.Reason, 500), Summary: p.Summary,
		Details: details, Payload: payload, Hash: sum[:], ExpiresAt: expires,
	})
	if err != nil {
		return Approval{}, fmt.Errorf("store approval: %w", lookup(err))
	}
	return Approval{ID: stored.ID, Action: req.Action, ExpiresAt: expires, Summary: p.Summary,
		Changes: p.Changes, Warnings: p.Warnings, AssertionOptions: options}, nil
}

func roundTrip(in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// assertionOptions is a PublicKeyCredentialRequestOptionsJSON offering only the
// person's own passkeys.
func (s *Service) assertionOptions(ctx context.Context, userID string, challenge []byte) (json.RawMessage, error) {
	registry, err := s.cfg.Signer.Passkeys(ctx)
	if err != nil {
		return nil, unavailable("The warden-signer does not respond")
	}
	type credential struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	}
	var own []credential
	for _, k := range registry.Passkeys {
		if k.UserID == userID {
			own = append(own, credential{"public-key", base64.RawURLEncoding.EncodeToString(k.CredentialID)})
		}
	}
	if len(own) == 0 {
		return nil, forbidden("The account has no passkey yet")
	}
	return json.Marshal(map[string]any{
		"challenge": base64.RawURLEncoding.EncodeToString(challenge), "rpId": s.cfg.RPID, "allowCredentials": own,
		"userVerification": "required", "timeout": approvalTTL.Milliseconds(),
	})
}

// signerRefusal tells a refused passkey from a signer that could not be asked.
func signerRefusal(err error) error {
	for _, known := range signer.ErrorCodes() {
		if errors.Is(err, known) {
			return forbidden("The warden-signer refused: %s", clean(strings.TrimPrefix(known.Error(), "signer: "), 200))
		}
	}
	return unavailable("The warden-signer could not complete the request")
}

// ownPasskey refuses an answer given with someone else's passkey: the signer
// accepts any person who may approve, and the hub's audit names the actor.
func (s *Service) ownPasskey(ctx context.Context, a Actor, assertion []byte) error {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(assertion)
	if err != nil {
		return invalid("Passkey response is not valid")
	}
	registry, err := s.cfg.Signer.Passkeys(ctx)
	if err != nil {
		return unavailable("The warden-signer did not answer")
	}
	if !slices.ContainsFunc(registry.Passkeys, func(p signer.Passkey) bool {
		return p.UserID == a.ID && bytes.Equal(p.CredentialID, parsed.RawID)
	}) {
		return forbidden("This passkey is not yours")
	}
	return nil
}

// CompleteApproval verifies the passkey's answer and carries the change out.
func (s *Service) CompleteApproval(ctx context.Context, a Actor, id string, assertion json.RawMessage) (ApprovalResult, error) {
	var none ApprovalResult
	if err := person(a, store.RoleViewer); err != nil {
		return none, err
	}
	if len(assertion) == 0 || len(assertion) > 64<<10 {
		return none, ErrInvalid
	}
	// Covers every path below that reaches the signer.
	if err := s.ownPasskey(ctx, a, assertion); err != nil {
		return none, err
	}
	s.mu.Lock()
	held, isTakeover := s.held[id]
	s.mu.Unlock()
	if isTakeover {
		return s.completeTakeover(ctx, a, id, held, assertion)
	}
	if err := s.writable(ctx); err != nil {
		return none, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, err := s.store.Approval(ctx, id)
	if err != nil {
		return none, lookup(err)
	}
	// Someone else's approval does not exist for this person.
	if stored.UserID != a.ID {
		return none, ErrNotFound
	}
	if !stored.UsedAt.IsZero() || !s.now().Before(stored.ExpiresAt) {
		return none, conflict("Approval request was already used or has expired")
	}
	var p plan
	var box sealed
	if err := errors.Join(json.Unmarshal(stored.Details, &p), json.Unmarshal(stored.Payload, &box)); err != nil {
		return none, fmt.Errorf("read approval: %w", err)
	}
	for _, raw := range box.Payloads {
		c := new(wardenv1.Command)
		if err := proto.Unmarshal(raw, c); err != nil {
			return none, fmt.Errorf("read approval: %w", err)
		}
		p.commands = append(p.commands, c)
	}
	p.traps = box.Traps
	// The role may have changed since the approval was prepared.
	if err := person(a, roleFor(p.Action)); err != nil {
		return none, err
	}
	if err := s.preflight(ctx, &p); err != nil {
		return none, err
	}
	operationID := store.NewID()
	switch {
	case p.Change != nil:
		return s.applyChange(ctx, a, id, operationID, &p, assertion)
	case p.SSH != nil:
		return s.openTerminal(ctx, a, id, operationID, &p, assertion)
	}

	signed, err := s.cfg.Signer.Approve(ctx, box.Payloads, assertion)
	if err != nil {
		return none, signerRefusal(err)
	}
	if len(signed) != len(box.Payloads) {
		return none, errors.New("approve: the signer returned a different number of commands")
	}
	for i, c := range signed {
		if string(c.GetPayload()) != string(box.Payloads[i]) {
			return none, errors.New("approve: the signer signed different bytes")
		}
	}
	if err := s.consume(ctx, a, id, operationID, &p, assertion); err != nil {
		return none, err
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if err := s.execute(ctx, a, operationID, &p, signed); err != nil {
		return none, lookup(err)
	}
	return ApprovalResult{OperationID: operationID}, nil
}

// consume spends the approval, decides the proposal behind it and audits, all
// before anything is queued.
func (s *Service) consume(ctx context.Context, a Actor, id, operationID string, p *plan, assertion []byte) error {
	sum := sha256.Sum256(assertion)
	if err := s.store.ConsumeApproval(ctx, id, a.ID, sum[:], operationID); err != nil {
		return lookup(err)
	}
	if p.ProposalID != "" {
		if err := s.store.DecideProposal(ctx, p.ProposalID, store.ProposalApproved, a.label()); err != nil {
			return lookup(err)
		}
		s.changed("proposal", p.ProposalID)
	}
	return s.audit(ctx, a, p.Action, strings.Join(p.affected(), ","), p.Summary)
}

// preflight refuses a plan the world has moved on from.
func (s *Service) preflight(ctx context.Context, p *plan) error {
	if p.ProposalID != "" {
		if _, err := s.pendingProposal(ctx, p.ProposalID); err != nil {
			return err
		}
	}
	if len(p.commands) == 0 {
		return nil
	}
	term, _, err := s.gw.Leadership(ctx)
	if err != nil {
		return err
	}
	for _, c := range p.commands {
		if c.GetTerm() != term {
			return conflict("Control has changed, prepare again")
		}
	}
	// Checked before the passkey is spent: an agent refuses a sequence below
	// one it already accepted, and the number is part of what is signed.
	if err := s.gw.InOrder(ctx, p.KeyID, p.commands); errors.Is(err, gateway.ErrOutOfOrder) {
		return conflict("A newer command already exists for this server, prepare again")
	} else if err != nil {
		return err
	}
	if p.Effect.Policy != nil {
		cur, err := s.store.CurrentPolicy(ctx)
		if err != nil {
			return err
		}
		if cur.Version != p.Effect.Policy.Expected {
			return conflict("The rule table has changed, review it again")
		}
	}
	if p.Confirm || p.Action == "agent.update" {
		busy, err := s.rolloutRunning(ctx)
		if err != nil {
			return err
		}
		if busy {
			return conflict("A firewall change is already in progress")
		}
	} else if p.Effect.Isolate == nil && p.Effect.Release == nil {
		// Anything else sent in between could overtake a held stage.
		waiting, err := s.heldServers(ctx)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(p.affected(), func(id string) bool { return waiting[id] }) {
			return conflict("Server is waiting its turn in a firewall change batch")
		}
	}
	if p.Effect.Isolate != nil {
		// The fleet may have lost servers since this was prepared.
		b, err := s.newBuilder(ctx, Actor{}, p.Action, "")
		if err != nil {
			return lookup(err)
		}
		return b.isolatable(p.Effect.Isolate)
	}
	return nil
}

// gatewayCommand builds a command without the store.
func gatewayCommand(serverID string, sequence, term uint64, now time.Time, ttl time.Duration) *wardenv1.Command {
	return &wardenv1.Command{Id: store.NewID(), ServerId: serverID, Sequence: sequence, Term: term,
		IssuedAt: timestamppb.New(now), ExpiresAt: timestamppb.New(now.Add(ttl))}
}

// prepareTakeover works without writing anything.
func (s *Service) prepareTakeover(ctx context.Context, a Actor, req PrepareRequest) (Approval, error) {
	if err := person(a, store.RoleOwner); err != nil {
		return Approval{}, err
	}
	if err := decode(req.Params, &struct{}{}); err != nil {
		return Approval{}, err
	}
	term, standby, err := s.gw.Leadership(ctx)
	if err != nil {
		return Approval{}, err
	}
	if !standby || s.cfg.Takeover == nil {
		return Approval{}, conflict("Only the standby hub can take over")
	}
	term = max(term, s.cfg.Takeover.Term()) + 1
	// The view shown may be minutes old; a server enrolled since would be left
	// without a command.
	latest, err := s.cfg.Takeover.Latest(ctx)
	if err != nil {
		s.log.Error("read the newest copy", "error", err)
		return Approval{}, unavailable("No copy could be read to take over from")
	}
	servers := latest.Servers
	warnings := []policy.Warning{{Level: "danger", Text: "Take over only when the primary hub is certainly stopped"}}
	if age := s.now().Sub(latest.DataAt); !latest.Fetched || age >= 2*time.Minute {
		warnings = append(warnings, policy.Warning{Level: "warning", Text: fmt.Sprintf(
			"Data is %s old, servers added after that will need to confirm again", quantity(max(1, int(age/time.Minute)), "minute"))})
	}
	// Sequences come from the clock: this copy of the database may be behind
	// what the old hub handed out, and it cannot be written anyway.
	sequence := uint64(s.now().UnixMicro())
	var payloads [][]byte
	var changes []policy.ServerDiff
	for _, v := range servers {
		if v.Status == store.ServerPending {
			continue
		}
		c := gatewayCommand(v.ID, sequence, term, s.now(), isolationTTL)
		c.Reason = clean(req.Reason, 500)
		c.Body = &wardenv1.Command_AssumeLeadership{AssumeLeadership: &wardenv1.AssumeLeadership{
			Term: term, HubId: s.gw.HubID()}}
		raw, err := encode.Marshal(c)
		if err != nil {
			return Approval{}, fmt.Errorf("encode command: %w", err)
		}
		payloads = append(payloads, raw)
		changes = append(changes, policy.ServerDiff{ServerID: v.ID, ServerName: v.Name,
			Added: []string{fmt.Sprintf("Take over hub %s as primary hub, term %d", s.gw.HubID(), term)}})
	}
	if len(payloads) == 0 {
		return Approval{}, conflict("No enrolled server is available to sign the takeover commands")
	}
	if len(payloads) > signer.MaxPayloads {
		return Approval{}, conflict("Too many servers to sign in one go (at most %d)", signer.MaxPayloads)
	}
	challenge := signer.ApprovalChallenge(payloads)
	options, err := s.assertionOptions(ctx, a.ID, challenge[:])
	if err != nil {
		return Approval{}, err
	}
	id, expires := store.NewID(), s.now().Add(approvalTTL)
	s.mu.Lock()
	clear(s.held) // only the newest matters
	s.held[id] = heldTakeover{a.ID, a.label(), payloads, expires}
	s.mu.Unlock()
	return Approval{ID: id, Action: req.Action, ExpiresAt: expires, AssertionOptions: options,
		Summary: "Take over the primary hub role", Changes: changes,
		Warnings: warnings}, nil
}

func (s *Service) completeTakeover(ctx context.Context, a Actor, id string, h heldTakeover, assertion []byte) (ApprovalResult, error) {
	var none ApprovalResult
	if err := person(a, store.RoleOwner); err != nil {
		return none, err
	}
	if h.userID != a.ID {
		return none, ErrNotFound
	}
	if !s.now().Before(h.expires) {
		return none, conflict("Approval request has expired")
	}
	signed, err := s.cfg.Signer.Approve(ctx, h.payloads, assertion)
	if err != nil {
		return none, signerRefusal(err)
	}
	s.mu.Lock()
	_, unused := s.held[id]
	delete(s.held, id)
	s.mu.Unlock()
	if !unused {
		return none, conflict("Approval request was already used")
	}
	operationID := store.NewID()
	if err := s.cfg.Takeover.TakeOver(ctx, h.user, operationID, signed); err != nil {
		s.log.Error("take over", "error", err)
		return none, conflict("Could not take over")
	}
	return ApprovalResult{OperationID: operationID}, nil
}
