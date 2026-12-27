package store

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// AI permission levels.
const (
	AIRead    = "read"
	AIPropose = "propose"
	AIAct     = "act"
)

// AIClient is an AI agent allowed to use MCP.
type AIClient struct {
	ID         string
	Name       string
	Level      string
	Tools      []string
	ServerIDs  []string // empty means every server; the mcp package decides
	Enabled    bool
	CreatedAt  time.Time
	LastUsedAt time.Time
}

// AICall is one tool call. The caller removes secrets from Arguments.
type AICall struct {
	ID         string
	ClientID   string
	ClientName string
	Tool       string
	Arguments  string
	Outcome    string
	At         time.Time
}

const aiClientColumns = `SELECT id, name, level, tools, server_ids, enabled, created_at, last_used_at, secret_hash FROM ai_clients`

func scanAIClientHash(r scanner) (AIClient, []byte, error) {
	var c AIClient
	var tools, servers string
	var created, used int64
	var hash []byte
	if err := r.Scan(&c.ID, &c.Name, &c.Level, &tools, &servers, &c.Enabled, &created, &used, &hash); err != nil {
		return c, nil, err
	}
	c.CreatedAt, c.LastUsedAt = fromMS(created), fromMS(used)
	if err := fromJSON(tools, &c.Tools); err != nil {
		return c, nil, err
	}
	return c, hash, fromJSON(servers, &c.ServerIDs)
}

func scanAIClient(r scanner) (AIClient, error) {
	c, _, err := scanAIClientHash(r)
	return c, err
}

// CreateAIClient stores a client and the hash of its random secret.
func (s *Store) CreateAIClient(ctx context.Context, c AIClient, secret string) (AIClient, error) {
	if c.Name == "" || len(c.Name) > 100 || len(secret) < 20 {
		return AIClient{}, fmt.Errorf("create ai client: %w", ErrInvalid)
	}
	c.ID, c.CreatedAt = NewID(), fromMS(ms(s.now()))
	_, err := s.core.w.ExecContext(ctx, `INSERT INTO ai_clients (id, name, secret_hash, level, tools, server_ids, enabled, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, c.ID, c.Name, hashSecret(secret), c.Level, jsonText(c.Tools), jsonText(c.ServerIDs),
		c.Enabled, ms(c.CreatedAt))
	return c, wrap("create ai client", err)
}

// AIClient returns one client.
func (s *Store) AIClient(ctx context.Context, id string) (AIClient, error) {
	c, err := scanAIClient(s.core.r.QueryRowContext(ctx, aiClientColumns+` WHERE id = ?`, id))
	return c, wrap("get ai client", err)
}

// AIClients returns every client ordered by name.
func (s *Store) AIClients(ctx context.Context) ([]AIClient, error) {
	out, err := collect(ctx, s.core.r, scanAIClient, aiClientColumns+` ORDER BY name LIMIT 200`)
	return out, wrap("list ai clients", err)
}

// AuthenticateAIClient returns the enabled client with this ID and secret.
// Every failure is ErrNotFound.
func (s *Store) AuthenticateAIClient(ctx context.Context, id, secret string) (AIClient, error) {
	c, hash, err := scanAIClientHash(s.core.r.QueryRowContext(ctx, aiClientColumns+` WHERE id = ?`, id))
	if err == nil && (subtle.ConstantTimeCompare(hash, hashSecret(secret)) != 1 || !c.Enabled) {
		err = ErrNotFound
	}
	if err != nil {
		return AIClient{}, wrap("authenticate ai client", err)
	}
	now := ms(s.now())
	_, err = s.core.w.ExecContext(ctx, `UPDATE ai_clients SET last_used_at = ? WHERE id = ? AND last_used_at <= ?`, now, id, now-60_000)
	return c, wrap("authenticate ai client", err)
}

// UpdateAIClient replaces name, level, tools, scope and enablement.
func (s *Store) UpdateAIClient(ctx context.Context, c AIClient) error {
	return s.execOne(ctx, "update ai client", `UPDATE ai_clients SET name = ?, level = ?, tools = ?, server_ids = ?, enabled = ? WHERE id = ?`,
		c.Name, c.Level, jsonText(c.Tools), jsonText(c.ServerIDs), c.Enabled, c.ID)
}

// DeleteAIClient removes a client; its call log stays.
func (s *Store) DeleteAIClient(ctx context.Context, id string) error {
	return s.execOne(ctx, "delete ai client", `DELETE FROM ai_clients WHERE id = ?`, id)
}

// DisableAllAIClients is the kill switch.
func (s *Store) DisableAllAIClients(ctx context.Context) error {
	_, err := s.core.w.ExecContext(ctx, `UPDATE ai_clients SET enabled = 0`)
	return wrap("disable ai clients", err)
}

// RecordAICall appends to the call log.
func (s *Store) RecordAICall(ctx context.Context, c AICall) error {
	_, err := s.core.w.ExecContext(ctx, `INSERT INTO ai_calls (id, client_id, client_name, tool, arguments, outcome, at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, NewID(), c.ClientID, c.ClientName, clip(c.Tool, 100), clip(c.Arguments, 4096),
		clip(c.Outcome, 512), ms(s.now()))
	return wrap("record ai call", err)
}

// AICalls lists calls, newest first.
func (s *Store) AICalls(ctx context.Context, p PageRequest) (Page[AICall], error) {
	out, err := page(ctx, s.core.r, p, `SELECT id, client_id, client_name, tool, arguments, outcome, at FROM ai_calls`, where{}, "at", "id",
		func(r scanner) (AICall, error) {
			var c AICall
			var at int64
			err := r.Scan(&c.ID, &c.ClientID, &c.ClientName, &c.Tool, &c.Arguments, &c.Outcome, &at)
			c.At = fromMS(at)
			return c, err
		}, func(c AICall) (int64, string) { return ms(c.At), c.ID })
	return out, wrap("list ai calls", err)
}

// CountAICalls counts a client's calls of one tool since a time, for quotas.
func (s *Store) CountAICalls(ctx context.Context, clientID, tool string, since time.Time) (int, error) {
	var n int
	err := s.core.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM ai_calls WHERE client_id = ? AND tool = ? AND at >= ?`,
		clientID, tool, ms(since)).Scan(&n)
	return n, wrap("count ai calls", err)
}

// Proposal statuses.
const (
	ProposalPending  = "pending"
	ProposalApproved = "approved"
	ProposalRejected = "rejected"
	ProposalExpired  = "expired"
)

// Proposal is a change an AI client asks a person to approve.
type Proposal struct {
	ID         string
	ClientID   string
	ClientName string
	Action     string
	Params     json.RawMessage
	Summary    string
	Reason     string // written by the AI: untrusted
	Risk       string
	Status     string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	DecidedBy  string
	DecidedAt  time.Time
}

// CreateProposal stores a pending proposal; ExpiresAt is required.
func (s *Store) CreateProposal(ctx context.Context, p Proposal) (Proposal, error) {
	if !p.ExpiresAt.After(s.now()) || len(p.Params) > 64<<10 {
		return Proposal{}, fmt.Errorf("create proposal: %w", ErrInvalid)
	}
	p.ID, p.CreatedAt, p.Status = NewID(), fromMS(ms(s.now())), ProposalPending
	_, err := s.core.w.ExecContext(ctx, `INSERT INTO proposals (id, client_id, client_name, action, params, summary, reason, risk,
		status, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`, p.ID, p.ClientID, p.ClientName, p.Action,
		string(p.Params), clip(p.Summary, 4096), clip(p.Reason, 4096), clip(p.Risk, 4096), ms(p.CreatedAt), ms(p.ExpiresAt))
	return p, wrap("create proposal", err)
}

const proposalColumns = `SELECT id, client_id, client_name, action, params, summary, reason, risk, status, created_at,
	expires_at, decided_by, decided_at FROM proposals`

func (s *Store) scanProposal(r scanner) (Proposal, error) {
	var p Proposal
	var params string
	var created, expires, decided int64
	err := r.Scan(&p.ID, &p.ClientID, &p.ClientName, &p.Action, &params, &p.Summary, &p.Reason, &p.Risk, &p.Status,
		&created, &expires, &p.DecidedBy, &decided)
	p.Params = json.RawMessage(params)
	p.CreatedAt, p.ExpiresAt, p.DecidedAt = fromMS(created), fromMS(expires), fromMS(decided)
	if p.Status == ProposalPending && !p.ExpiresAt.After(s.now()) {
		p.Status = ProposalExpired
	}
	return p, err
}

// Proposal returns one proposal.
func (s *Store) Proposal(ctx context.Context, id string) (Proposal, error) {
	p, err := s.scanProposal(s.core.r.QueryRowContext(ctx, proposalColumns+` WHERE id = ?`, id))
	return p, wrap("get proposal", err)
}

// Proposals lists proposals, newest first; status may be empty.
func (s *Store) Proposals(ctx context.Context, status string, pr PageRequest) (Page[Proposal], error) {
	var w where
	switch status {
	case "":
	case ProposalPending:
		w.add("status = 'pending' AND expires_at > ?", ms(s.now()))
	case ProposalExpired:
		w.add("(status = 'expired' OR (status = 'pending' AND expires_at <= ?))", ms(s.now()))
	default:
		w.add("status = ?", status)
	}
	out, err := page(ctx, s.core.r, pr, proposalColumns, w, "created_at", "id", s.scanProposal,
		func(p Proposal) (int64, string) { return ms(p.CreatedAt), p.ID })
	return out, wrap("list proposals", err)
}

// DecideProposal approves or rejects a pending, unexpired proposal once.
func (s *Store) DecideProposal(ctx context.Context, id, status, by string) error {
	if status != ProposalApproved && status != ProposalRejected {
		return fmt.Errorf("decide proposal: %w", ErrInvalid)
	}
	now := ms(s.now())
	err := s.execOne(ctx, "decide proposal", `UPDATE proposals SET status = ?, decided_by = ?, decided_at = ?
		WHERE id = ? AND status = 'pending' AND expires_at > ?`, status, by, now, id, now)
	return s.missingOrConflict(ctx, err, `SELECT 1 FROM proposals WHERE id = ?`, id)
}

// missingOrConflict turns "nothing updated" into ErrConflict when the row
// exists but was in the wrong state.
func (s *Store) missingOrConflict(ctx context.Context, err error, exists string, args ...any) error {
	if !errors.Is(err, ErrNotFound) {
		return err
	}
	var one int
	if s.core.r.QueryRowContext(ctx, exists, args...).Scan(&one) == nil {
		return fmt.Errorf("%w: not in a state that allows this", ErrConflict)
	}
	return err
}

// Approval is a change prepared for a person to sign with their passkey.
// Payload holds the exact command bytes and is encrypted at rest.
type Approval struct {
	ID          string
	UserID      string
	Action      string
	Params      json.RawMessage
	Reason      string
	Summary     string
	Details     json.RawMessage // changes, warnings and assertion options
	Payload     []byte
	Hash        []byte
	Signature   []byte
	OperationID string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	UsedAt      time.Time
}

// CreateApproval stores a prepared approval; ExpiresAt is required.
func (s *Store) CreateApproval(ctx context.Context, a Approval) (Approval, error) {
	if !a.ExpiresAt.After(s.now()) || len(a.Payload) > 4<<20 {
		return Approval{}, fmt.Errorf("create approval: %w", ErrInvalid)
	}
	a.ID, a.CreatedAt = NewID(), fromMS(ms(s.now()))
	sealed, err := s.cipher.Seal("approvals", "payload", a.ID, a.Payload)
	if err != nil {
		return Approval{}, fmt.Errorf("create approval: %w", err)
	}
	_, err = s.core.w.ExecContext(ctx, `INSERT INTO approvals (id, user_id, action, params, reason, summary, details, payload, hash,
		created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, a.ID, a.UserID, a.Action, string(a.Params),
		clip(a.Reason, 4096), a.Summary, string(a.Details), sealed, a.Hash, ms(a.CreatedAt), ms(a.ExpiresAt))
	return a, wrap("create approval", err)
}

// Approval returns one approval.
func (s *Store) Approval(ctx context.Context, id string) (Approval, error) {
	var a Approval
	var params, details string
	var sealed []byte
	var created, expires, used int64
	err := s.core.r.QueryRowContext(ctx, `SELECT id, user_id, action, params, reason, summary, details, payload, hash, signature,
		operation_id, created_at, expires_at, used_at FROM approvals WHERE id = ?`, id).
		Scan(&a.ID, &a.UserID, &a.Action, &params, &a.Reason, &a.Summary, &details, &sealed, &a.Hash, &a.Signature,
			&a.OperationID, &created, &expires, &used)
	if err != nil {
		return Approval{}, wrap("get approval", err)
	}
	a.Params, a.Details = json.RawMessage(params), json.RawMessage(details)
	a.CreatedAt, a.ExpiresAt, a.UsedAt = fromMS(created), fromMS(expires), fromMS(used)
	a.Payload, err = s.cipher.Open("approvals", "payload", a.ID, sealed)
	return a, wrap("get approval", err)
}

// ConsumeApproval marks the user's own unexpired approval used and records the
// signature and operation. It succeeds once.
func (s *Store) ConsumeApproval(ctx context.Context, id, userID string, signature []byte, operationID string) error {
	now := ms(s.now())
	err := s.execOne(ctx, "consume approval", `UPDATE approvals SET used_at = ?, signature = ?, operation_id = ?
		WHERE id = ? AND user_id = ? AND used_at = 0 AND expires_at > ?`, now, signature, operationID, id, userID, now)
	return s.missingOrConflict(ctx, err, `SELECT 1 FROM approvals WHERE id = ? AND user_id = ?`, id, userID)
}

// PendingApprovals counts what a person has prepared and neither signed nor let
// expire.
func (s *Store) PendingApprovals(ctx context.Context, userID string) (int, error) {
	var n int
	err := s.core.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM approvals WHERE user_id = ? AND used_at = 0 AND expires_at > ?`,
		userID, ms(s.now())).Scan(&n)
	return n, wrap("count approvals", err)
}
