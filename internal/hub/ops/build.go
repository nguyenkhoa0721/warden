package ops

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/store"
	"warden/internal/policy"
	"warden/internal/signer"
)

const (
	commandTTL = time.Hour
	// Isolation must reach a server whenever it comes back that day.
	isolationTTL = 24*time.Hour - time.Minute
	// An agent may take 30 minutes to install packages, and the last of three
	// stages waits for both before it.
	packagesTTL = 3 * time.Hour
	approvalTTL = 5 * time.Minute
	// maxPendingApprovals bounds what one person can leave unsigned.
	maxPendingApprovals = 20
)

// plan is a change worked out from an intent: what a person is shown, what they
// sign and what the hub does once they have.
type plan struct {
	Action   string              `json:"action"`
	Summary  string              `json:"summary"`
	Changes  []policy.ServerDiff `json:"changes"`
	Warnings []policy.Warning    `json:"warnings"`
	// Stages run one after another; a failure stops the later ones.
	Stages  [][]planServer `json:"stages"`
	Confirm bool           `json:"confirm"` // each stage waits to be kept
	Effect  effect         `json:"effect"`
	// ProposalID is the AI proposal this approves.
	ProposalID string             `json:"proposal_id,omitempty"`
	Change     *signer.Change     `json:"change,omitempty"`
	KeyName    string             `json:"key_name,omitempty"`
	SSH        *signer.SSHRequest `json:"ssh,omitempty"`
	KeyID      string             `json:"key_id"`

	commands []*wardenv1.Command
	traps    []store.Trap // secret: kept only in the encrypted payload
}

type planServer struct {
	ServerID string `json:"server_id"`
	Commands []int  `json:"commands"`
}

// sealed is what the approval keeps encrypted.
type sealed struct {
	Payloads [][]byte     `json:"payloads"`
	Traps    []store.Trap `json:"traps,omitempty"`
}

// effect is what the hub records about a change.
type effect struct {
	Policy      *policyEffect      `json:"policy,omitempty"`
	Allowlist   []store.AllowEntry `json:"allowlist,omitempty"`
	SetAllow    bool               `json:"set_allow,omitempty"`
	Route       *routeEffect       `json:"route,omitempty"`
	Relay       *store.Relay       `json:"relay,omitempty"`
	Isolate     []string           `json:"isolate,omitempty"`
	Release     []string           `json:"release,omitempty"`
	Blocked     []string           `json:"blocked,omitempty"` // isolated servers the targets are told to block
	TrapsServer string             `json:"traps_server,omitempty"`
	AppSec      string             `json:"appsec,omitempty"`
	TrustHub    string             `json:"trust_hub,omitempty"` // gateway.HubTrustID the targets are told of
	Reason      string             `json:"reason,omitempty"`
	// HoldFreeze is the server a person unfroze something on.
	HoldFreeze string `json:"hold_freeze,omitempty"`
	// Ban and LiftBan are a ban a person approved adding, and the ID of one
	// they approved lifting.
	Ban     *banEffect `json:"ban,omitempty"`
	LiftBan string     `json:"lift_ban,omitempty"`
}

type policyEffect struct {
	Expected  int               `json:"expected"`
	Save      bool              `json:"save"`
	Rules     []policy.Rule     `json:"rules"`
	Modes     map[string]string `json:"modes,omitempty"` // recorded per server once it kept them
	OpenRule  string            `json:"open_rule,omitempty"`
	OpenOld   policy.Path       `json:"open_old,omitempty"`
	CloseRule string            `json:"close_rule,omitempty"`
}

type routeEffect struct {
	A      string   `json:"a"`
	B      string   `json:"b"`
	Route  string   `json:"route"`
	Relays []string `json:"relays"`
}

// builder carries what every action needs.
type builder struct {
	s       *Service
	ctx     context.Context
	actor   Actor
	reason  string
	term    uint64
	fleet   policy.Fleet
	servers map[string]store.Server
	order   []store.Server
	plan    *plan
}

func (s *Service) newBuilder(ctx context.Context, a Actor, action, reason string) (*builder, error) {
	term, _, err := s.gw.Leadership(ctx)
	if err != nil {
		return nil, err
	}
	fleet, list, err := s.gw.Fleet(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := s.cfg.Signer.PublicKeys(ctx)
	if err != nil {
		return nil, unavailable("The warden-signer does not respond")
	}
	b := &builder{s: s, ctx: ctx, actor: a, reason: clean(reason, 500), term: term, fleet: fleet, order: list,
		servers: map[string]store.Server{}, plan: &plan{Action: action, KeyID: keys.ApprovalKeyID}}
	for _, v := range list {
		b.servers[v.ID] = v
	}
	return b, nil
}

// server returns an enrolled server.
func (b *builder) server(id string) (store.Server, error) {
	v, ok := b.servers[id]
	if !ok {
		return v, &Error{Code: CodeNotFound, Message: "No such server"}
	}
	if v.Status == store.ServerPending {
		return v, conflict("Server %s is not enrolled yet", v.Name)
	}
	return v, nil
}

func (b *builder) enrolled() []store.Server {
	return slices.DeleteFunc(slices.Clone(b.order), func(v store.Server) bool { return v.Status == store.ServerPending })
}

// command adds a command for a server and returns its index.
func (b *builder) command(serverID string, ttl time.Duration, body func(*wardenv1.Command)) (int, error) {
	if len(b.plan.commands) >= signer.MaxPayloads {
		return 0, invalid("The change needs more than %d commands, split it up", signer.MaxPayloads)
	}
	c, err := b.s.gw.Draft(b.ctx, b.plan.KeyID, serverID, b.term, ttl)
	if err != nil {
		return 0, err
	}
	c.Reason = b.reason
	body(c)
	b.plan.commands = append(b.plan.commands, c)
	if v := b.servers[serverID]; v.Status == store.ServerOffline {
		b.warn("warning", serverID, "Server "+v.Name+" is offline; the command waits until it reconnects")
	}
	return len(b.plan.commands) - 1, nil
}

// single puts one command on one server in the first stage.
func (b *builder) single(serverID string, body func(*wardenv1.Command)) error {
	i, err := b.command(serverID, commandTTL, body)
	if err != nil {
		return err
	}
	b.add(0, serverID, i)
	return nil
}

// simple plans one command on one server.
func (b *builder) simple(serverID, summary string, body func(*wardenv1.Command)) error {
	v, err := b.server(serverID)
	if err != nil {
		return err
	}
	if err := b.single(serverID, body); err != nil {
		return err
	}
	b.plan.Summary = summary + " on " + v.Name
	b.note(serverID, []string{summary}, nil)
	return nil
}

func (b *builder) add(stage int, serverID string, command ...int) {
	for len(b.plan.Stages) <= stage {
		b.plan.Stages = append(b.plan.Stages, nil)
	}
	for n := range b.plan.Stages[stage] {
		if p := &b.plan.Stages[stage][n]; p.ServerID == serverID {
			p.Commands = append(p.Commands, command...)
			return
		}
	}
	b.plan.Stages[stage] = append(b.plan.Stages[stage], planServer{serverID, command})
}

// stageOf splits a rollout: one server, then a quarter, then the rest.
func stageOf(i, n int) int {
	switch {
	case i == 0:
		return 0
	case i <= (n+3)/4:
		return 1
	}
	return 2
}

func (b *builder) warn(level, serverID, text string) {
	w := policy.Warning{Level: level, ServerID: serverID, Text: text}
	if !slices.Contains(b.plan.Warnings, w) {
		b.plan.Warnings = append(b.plan.Warnings, w)
	}
}

func (b *builder) note(serverID string, added, removed []string) {
	b.plan.Changes = append(b.plan.Changes, policy.ServerDiff{ServerID: serverID, ServerName: b.servers[serverID].Name,
		Added: added, Removed: removed})
}

func (b *builder) names(ids []string) string {
	var out []string
	for _, id := range ids {
		out = append(out, b.servers[id].Name)
	}
	return strings.Join(out, ", ")
}

// affected lists the servers a plan changes.
func (p *plan) affected() []string {
	set := map[string]bool{}
	for _, c := range p.commands {
		set[c.GetServerId()] = true
	}
	if p.SSH != nil {
		set[p.SSH.ServerID] = true
	}
	return slices.Sorted(maps.Keys(set))
}

// roleFor is the least role that may approve an action.
func roleFor(action string) string {
	switch {
	case action == "agent.update" || action == "hub.takeover" || action == "hub.trust_standby" || action == "hub.lead" || strings.HasPrefix(action, "user."):
		return store.RoleOwner
	case strings.HasPrefix(action, "passkey."):
		return store.RoleViewer
	}
	return store.RoleOperator
}

var builders = map[string]func(*builder, json.RawMessage) error{
	"firewall.apply":    (*builder).firewallApply,
	"ban.add_range":     (*builder).banAddRange,
	"ban.remove_range":  (*builder).banRemoveRange,
	"path.switch":       (*builder).pathSwitch,
	"path.close_old":    (*builder).pathCloseOld,
	"mesh.pair_route":   (*builder).pairRoute,
	"relay.set":         (*builder).relaySet,
	"allowlist.set":     (*builder).allowlistSet,
	"workload.unfreeze": (*builder).unfreeze,
	"process.kill":      (*builder).kill,
	"unit.restart":      (*builder).restart,
	"server.isolate":    (*builder).isolate,
	"server.release":    (*builder).release,
	"traps.set":         (*builder).trapsSet,
	"appsec.set":        (*builder).appSec,
	"agent.update":      (*builder).agentUpdate,
	"packages.update":   (*builder).packagesUpdate,
	"ssh_key.remove":    (*builder).sshKeyRemove,
	"job.remove":        (*builder).jobRemove,
	"hub.trust_standby": (*builder).trustStandby,
	"hub.lead":          (*builder).hubLead,
	"terminal.open":     (*builder).terminal,
	"passkey.add":       (*builder).passkeyAdd,
	"passkey.remove":    (*builder).passkeyRemove,
	"user.add":          (*builder).userAdd,
	"user.remove":       (*builder).userRemove,
	"user.role":         (*builder).userRole,
}
