package ops

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/gateway"
	"warden/internal/hub/store"
)

const (
	proposalTTL    = 30 * time.Minute
	maxPending     = 10
	maxAIBan       = 24 * time.Hour
	aiBansPerHour  = 20
	freezesPerHour = 3
	checksPerHour  = 30
	freezeScore    = 100
)

// proposalTools names the tool that may propose each action.
var proposalTools = map[string]string{
	"firewall.apply": "propose_firewall_change", "process.kill": "propose_kill_process",
	"workload.unfreeze": "propose_unfreeze", "unit.restart": "propose_restart_service",
	"server.isolate": "propose_isolate_server", "ssh_key.remove": "propose_remove_ssh_key",
	"job.remove": "propose_remove_job", "packages.update": "propose_update_packages",
}

// manualActions have no command: a person carries them out on the server.
var manualActions = map[string]string{
	"ssh_key.remove": "Remove SSH key", "job.remove": "Remove scheduled job", "packages.update": "Update packages",
}

// checks are the built-in, read-only checks an agent has.
var checks = []string{"package_integrity", "file_integrity", "sshd_config", "pending_updates", "docker_exposure", "listening_ports"}

var actTools = []string{"ban_ip_temporarily", "freeze_workload", "acknowledge_incident", "run_check"}

var (
	fingerprintPattern = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
	packagePattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9+._:~-]{0,100}$`)
)

// manualTarget checks what a manual proposal names, since a person will act on
// exactly that text.
func manualTarget(action, target string) (string, error) {
	switch action {
	case "ssh_key.remove":
		if !fingerprintPattern.MatchString(target) {
			return "", invalid("Target must be the SHA256:... fingerprint of the key")
		}
	case "packages.update":
		names := strings.FieldsFunc(target, func(r rune) bool { return r == ',' || r == ' ' })
		if len(names) == 0 || len(names) > 20 || len(target) > 300 ||
			slices.ContainsFunc(names, func(n string) bool { return !packagePattern.MatchString(n) }) {
			return "", invalid("Target must be package names separated by commas")
		}
		return strings.Join(names, ", "), nil
	default:
		if target == "" || target != clean(target, 200) {
			return "", invalid("Target must be a job name")
		}
	}
	return target, nil
}

var checkPattern = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)

// act allows an AI client at level act that was given the tool by name.
func (s *Service) act(ctx context.Context, a Actor, tool string) error {
	if a.Kind != KindAI || a.ID == "" || a.Level != store.AIAct || !slices.Contains(a.Tools, tool) {
		return ErrForbidden
	}
	return s.writable(ctx)
}

// quota counts a use of an act tool against its hourly limit. The count is in
// the database, so restarting the hub does not reset it.
func (s *Service) quota(ctx context.Context, a Actor, tool string, limit int, arguments string) error {
	s.quotaMu.Lock()
	defer s.quotaMu.Unlock()
	n, err := s.store.CountSuccessfulAICalls(ctx, a.ID, tool, s.now().Add(-time.Hour))
	if err != nil {
		return err
	}
	if n >= limit {
		return &Error{Code: CodeRateLimited, Message: fmt.Sprintf("%s: at most %d per hour", tool, limit)}
	}
	return lookup(s.store.RecordAICall(ctx, store.AICall{ClientID: a.ID, ClientName: a.label(), Tool: tool,
		Arguments: clean(arguments, 500), Outcome: "ok", At: s.now()}))
}

// BanTemporarily is the AI's ban_ip_temporarily: one address, at most a day.
func (s *Service) BanTemporarily(ctx context.Context, a Actor, ip, reason string, d time.Duration) (BanResult, error) {
	if err := s.act(ctx, a, "ban_ip_temporarily"); err != nil {
		return BanResult{}, err
	}
	if a.scoped() {
		return BanResult{}, forbidden("The ban applies to every server, so a client limited to some servers may not use it")
	}
	p, err := gateway.ParsePrefix(ip)
	if err != nil || !p.IsSingleIP() || d <= 0 || d > maxAIBan {
		return BanResult{}, invalid("Ban one IP only, for at most 24 hours")
	}
	if err := s.quota(ctx, a, "ban_ip_temporarily", aiBansPerHour, p.String()); err != nil {
		return BanResult{}, err
	}
	return s.ban(ctx, a, p, reason, "ai:"+a.label(), d)
}

// protectedWorkload says an AI may not freeze it: losing it would cut off the
// server or what manages it.
func protectedWorkload(w *wardenv1.WorkloadRef) bool {
	unit := w.GetSystemdUnit()
	for _, prefix := range []string{"ssh", "warden", "docker", "containerd", "systemd", "coolify", "crowdsec", "dbus"} {
		if strings.HasPrefix(unit, prefix) {
			return true
		}
	}
	return false
}

// FreezeWorkload is the AI's freeze_workload, allowed only while an incident of
// 100 points or more is open. It returns the operation.
func (s *Service) FreezeWorkload(ctx context.Context, a Actor, serverID, workload, reason string) (string, error) {
	if err := s.act(ctx, a, "freeze_workload"); err != nil {
		return "", err
	}
	if !a.sees(serverID) {
		return "", ErrNotFound
	}
	w, err := parseWorkload(workload)
	if err != nil {
		return "", err
	}
	if protectedWorkload(w) {
		return "", forbidden("Service is protected")
	}
	var containers []*wardenv1.ContainerSample
	if err := s.state(ctx, serverID, "containers", &containers); err != nil {
		return "", err
	}
	for _, c := range containers {
		if id := w.GetContainerId(); id != "" && strings.HasPrefix(c.GetId(), id) && strings.HasPrefix(c.GetName(), "coolify") {
			return "", forbidden("Service is protected")
		}
	}
	incident, err := s.store.ActiveIncident(ctx, serverID, s.now().Add(-24*time.Hour))
	if errors.Is(err, store.ErrNotFound) || err == nil && (incident.Score < freezeScore || incident.Status != store.IncidentOpen) {
		return "", forbidden("Freeze only when the server has an incident with a score of %d or more", freezeScore)
	}
	if err != nil {
		return "", err
	}
	if err := s.quota(ctx, a, "freeze_workload", freezesPerHour, serverID+" "+workload); err != nil {
		return "", err
	}
	if err := s.audit(ctx, a, "workload.freeze", serverID, workload+": "+reason); err != nil {
		return "", err
	}
	return s.automatic(ctx, a, "workload.freeze", "Freeze "+clean(workload, 100), serverID, clean(reason, 500),
		func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_FreezeWorkload{FreezeWorkload: &wardenv1.FreezeWorkload{Workload: w, IncidentId: incident.ID}}
		})
}

// RunCheck is the AI's run_check: a built-in, read-only check.
func (s *Service) RunCheck(ctx context.Context, a Actor, serverID, check string) (string, error) {
	if err := s.act(ctx, a, "run_check"); err != nil {
		return "", err
	}
	if !a.sees(serverID) {
		return "", ErrNotFound
	}
	v, err := s.store.Server(ctx, serverID)
	if err != nil || v.Status == store.ServerPending {
		return "", ErrNotFound
	}
	if !slices.Contains(checks, check) {
		return "", ErrInvalid
	}
	if err := s.quota(ctx, a, "run_check", checksPerHour, serverID+" "+check); err != nil {
		return "", err
	}
	return s.automatic(ctx, a, "check.run", "Run check "+check, serverID, "check", func(c *wardenv1.Command) {
		c.Body = &wardenv1.Command_RunCheck{RunCheck: &wardenv1.RunCheck{Check: check}}
	})
}

func proposalView(p store.Proposal, now time.Time) Proposal {
	status := p.Status
	if status == store.ProposalPending && !now.Before(p.ExpiresAt) {
		status = store.ProposalExpired
	}
	return Proposal{ID: p.ID, Action: p.Action, Summary: p.Summary, Reason: p.Reason, Risk: p.Risk,
		ClientName: p.ClientName, CreatedAt: p.CreatedAt, ExpiresAt: p.ExpiresAt, Status: status,
		Manual: manualActions[p.Action] != ""}
}

// CreateProposal records a change an AI asks a person to approve. It is checked
// the same way an approval is, so that what cannot be done is refused now.
func (s *Service) CreateProposal(ctx context.Context, a Actor, action string, params json.RawMessage, reason string) (Proposal, error) {
	var none Proposal
	tool := proposalTools[action]
	if a.Kind != KindAI || tool == "" || levelRank[a.Level] < levelRank[store.AIPropose] {
		return none, ErrForbidden
	}
	if err := reader(a, tool); err != nil {
		return none, err
	}
	if err := s.writable(ctx); err != nil {
		return none, err
	}
	if len(params) > 64<<10 {
		return none, ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pending, err := s.store.Proposals(ctx, store.ProposalPending, store.PageRequest{Limit: store.MaxLimit})
	if err != nil {
		return none, err
	}
	mine := 0
	for _, p := range pending.Items {
		if p.ClientID == a.ID && s.now().Before(p.ExpiresAt) {
			mine++
		}
	}
	if mine >= maxPending {
		return none, &Error{Code: CodeRateLimited, Message: "Too many proposals are still open"}
	}
	var summary, risk string
	var affected []string
	if label := manualActions[action]; label != "" {
		var p struct {
			ServerID string `json:"server_id"`
			Target   string `json:"target"`
		}
		if err := decode(params, &p); err != nil {
			return none, err
		}
		if !a.sees(p.ServerID) {
			return none, ErrNotFound
		}
		v, err := s.store.Server(ctx, p.ServerID)
		if err != nil {
			return none, lookup(err)
		}
		affected = []string{v.ID}
		target, err := manualTarget(action, p.Target)
		if err != nil {
			return none, err
		}
		summary, risk = label+" on "+v.Name+": "+target, "Must be done by hand"
	} else {
		b, err := s.newBuilder(ctx, a, action, reason)
		if err != nil {
			return none, lookup(err)
		}
		if err := builders[action](b, params); err != nil {
			return none, lookup(err)
		}
		affected, summary = b.plan.affected(), b.plan.Summary
		var warnings []string
		for _, w := range b.plan.Warnings {
			warnings = append(warnings, w.Text)
		}
		risk = clean(strings.Join(warnings, "; "), 500)
	}
	if slices.ContainsFunc(affected, func(id string) bool { return !a.sees(id) }) {
		return none, forbidden("The proposal touches a server outside the client's scope")
	}
	p, err := s.store.CreateProposal(ctx, store.Proposal{ClientID: a.ID, ClientName: a.label(), Action: action,
		Params: params, Summary: summary, Reason: clean(reason, 500), Risk: risk, Status: store.ProposalPending,
		ExpiresAt: s.now().Add(proposalTTL)})
	if err != nil {
		return none, lookup(err)
	}
	s.changed("proposal", p.ID)
	return proposalView(p, s.now()), s.audit(ctx, a, "proposal.create", p.ID, action+": "+summary)
}

func (s *Service) pendingProposal(ctx context.Context, id string) (store.Proposal, error) {
	p, err := s.store.Proposal(ctx, id)
	if err != nil {
		return p, lookup(err)
	}
	if p.Status != store.ProposalPending || !s.now().Before(p.ExpiresAt) {
		return p, conflict("Proposal was already handled or has expired")
	}
	return p, nil
}

// Proposals lists AI proposals. A client sees only its own.
func (s *Service) Proposals(ctx context.Context, a Actor, status string, p store.PageRequest) (List[Proposal], error) {
	out := List[Proposal]{Items: []Proposal{}}
	if a.Kind == KindUser {
		if err := person(a, store.RoleViewer); err != nil {
			return out, err
		}
	} else if a.Kind != KindAI || levelRank[a.Level] < levelRank[store.AIPropose] {
		return out, ErrForbidden
	}
	page, err := s.store.Proposals(ctx, status, p)
	if err != nil {
		return out, lookup(err)
	}
	for _, x := range page.Items {
		v := proposalView(x, s.now())
		if (a.Kind != KindAI || x.ClientID == a.ID) && (status == "" || v.Status == status) {
			out.Items = append(out.Items, v)
		}
	}
	out.NextCursor = page.NextCursor
	return out, nil
}

// CompleteProposal records that a person carried a manual proposal out. No
// command is made.
func (s *Service) CompleteProposal(ctx context.Context, a Actor, id string) error {
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return err
	}
	p, err := s.pendingProposal(ctx, id)
	if err != nil {
		return err
	}
	if manualActions[p.Action] == "" {
		return conflict("This proposal needs approval, it cannot be marked done by itself")
	}
	if err := s.store.DecideProposal(ctx, id, store.ProposalApproved, a.label()); err != nil {
		return lookup(err)
	}
	s.changed("proposal", id)
	return s.audit(ctx, a, "proposal.done", id, p.Summary)
}

// RejectProposal turns a proposal down.
func (s *Service) RejectProposal(ctx context.Context, a Actor, id string) error {
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return err
	}
	if _, err := s.pendingProposal(ctx, id); err != nil {
		return err
	}
	if err := s.store.DecideProposal(ctx, id, store.ProposalRejected, a.label()); err != nil {
		return lookup(err)
	}
	s.changed("proposal", id)
	return s.audit(ctx, a, "proposal.reject", id, "")
}

func clientView(c store.AIClient) AIClient {
	return AIClient{ID: c.ID, Name: c.Name, Level: c.Level, Tools: nonNil(c.Tools), ServerIDs: nonNil(c.ServerIDs),
		LastUsedAt: timePtr(c.LastUsedAt), Enabled: c.Enabled}
}

func (c AIClient) valid() error {
	if c.Name == "" || c.Name != clean(c.Name, 64) || levelRank[c.Level] == 0 || len(c.Tools) > 100 || len(c.ServerIDs) > 500 ||
		slices.ContainsFunc(c.Tools, func(t string) bool { return !checkPattern.MatchString(t) }) {
		return invalid("AI client configuration is not valid")
	}
	return nil
}

// AIClients lists the registered AI clients.
func (s *Service) AIClients(ctx context.Context, a Actor) ([]AIClient, error) {
	if err := person(a, store.RoleOwner); err != nil {
		return nil, err
	}
	list, err := s.store.AIClients(ctx)
	if err != nil {
		return nil, err
	}
	out := []AIClient{}
	for _, c := range list {
		out = append(out, clientView(c))
	}
	return out, nil
}

// CreateAIClient registers a client and returns its secret, once. The API must
// have run the passkey step-up first.
func (s *Service) CreateAIClient(ctx context.Context, a Actor, c AIClient) (AIClient, string, error) {
	if err := s.change(ctx, a, store.RoleOwner); err != nil {
		return AIClient{}, "", err
	}
	if err := c.valid(); err != nil {
		return AIClient{}, "", err
	}
	raw := make([]byte, 32)
	rand.Read(raw)
	secret := base64.RawURLEncoding.EncodeToString(raw)
	saved, err := s.store.CreateAIClient(ctx, store.AIClient{Name: c.Name, Level: c.Level, Tools: c.Tools,
		ServerIDs: c.ServerIDs, Enabled: true}, secret)
	if err != nil {
		return AIClient{}, "", lookup(err)
	}
	return clientView(saved), secret, s.audit(ctx, a, "ai.client.add", saved.ID, c.Name+" "+c.Level)
}

// UpdateAIClient changes a client. The API must have run the step-up first.
func (s *Service) UpdateAIClient(ctx context.Context, a Actor, c AIClient) error {
	if err := s.change(ctx, a, store.RoleOwner); err != nil {
		return err
	}
	if err := c.valid(); err != nil {
		return err
	}
	old, err := s.store.AIClient(ctx, c.ID)
	if err != nil {
		return lookup(err)
	}
	old.Name, old.Level, old.Tools, old.ServerIDs, old.Enabled = c.Name, c.Level, c.Tools, c.ServerIDs, c.Enabled
	if err := s.store.UpdateAIClient(ctx, old); err != nil {
		return lookup(err)
	}
	return s.audit(ctx, a, "ai.client.update", c.ID, fmt.Sprintf("%s %s enabled=%t", c.Name, c.Level, c.Enabled))
}

// DeleteAIClient removes a client. The API must have run the step-up first.
func (s *Service) DeleteAIClient(ctx context.Context, a Actor, id string) error {
	if err := s.change(ctx, a, store.RoleOwner); err != nil {
		return err
	}
	if err := s.store.DeleteAIClient(ctx, id); err != nil {
		return lookup(err)
	}
	return s.audit(ctx, a, "ai.client.delete", id, "")
}

// DisableAllAI switches every client off at once.
func (s *Service) DisableAllAI(ctx context.Context, a Actor) error {
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return err
	}
	if err := s.store.DisableAllAIClients(ctx); err != nil {
		return lookup(err)
	}
	return s.audit(ctx, a, "ai.disable_all", "", "")
}

// AICalls lists what AI clients did.
func (s *Service) AICalls(ctx context.Context, a Actor, p store.PageRequest) (List[AICall], error) {
	out := List[AICall]{Items: []AICall{}}
	if err := person(a, store.RoleViewer); err != nil {
		return out, err
	}
	page, err := s.store.AICalls(ctx, p)
	if err != nil {
		return out, lookup(err)
	}
	for _, c := range page.Items {
		out.Items = append(out.Items, AICall{ID: c.ID, At: c.At, ClientName: c.ClientName, Tool: c.Tool,
			Status: c.Outcome, Untrusted: map[string]string{"arguments": c.Arguments}})
	}
	out.NextCursor = page.NextCursor
	return out, nil
}

// RecordAICall logs a tool call. An act tool that was carried out is recorded
// by the act itself, because its limit counts those records; a refused one is
// logged here under the tool's name.
func (s *Service) RecordAICall(ctx context.Context, a Actor, tool, arguments, outcome string) error {
	if a.Kind != KindAI || a.ID == "" || !checkPattern.MatchString(tool) {
		return ErrForbidden
	}
	if name, ok := strings.CutSuffix(tool, "_failed"); ok && slices.Contains(actTools, name) {
		tool = name
	}
	if slices.Contains(actTools, tool) && outcome == "ok" {
		return nil
	}
	return lookup(s.store.RecordAICall(ctx, store.AICall{ClientID: a.ID, ClientName: a.label(), Tool: tool,
		Arguments: clean(arguments, 500), Outcome: clean(outcome, 100), At: s.now()}))
}
