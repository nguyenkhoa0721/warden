package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"warden/internal/hub/ops"
	"warden/internal/hub/store"
	"warden/internal/policy"
)

// Ops is the part of the hub's use cases AI agents reach; *ops.Service
// satisfies it. It holds nothing that approves, changes settings or opens a
// terminal.
type Ops interface {
	Servers(context.Context, ops.Actor) ([]ops.Server, error)
	Server(context.Context, ops.Actor, string) (ops.ServerDetail, error)
	ServerMetrics(context.Context, ops.Actor, string, time.Duration) (ops.Metrics, error)
	Incidents(context.Context, ops.Actor, ops.IncidentFilter, store.PageRequest) (ops.List[ops.Incident], error)
	Incident(context.Context, ops.Actor, string) (ops.IncidentDetail, error)
	Logins(context.Context, ops.Actor, string, store.PageRequest) (ops.List[ops.Login], error)
	Files(context.Context, ops.Actor, string, store.PageRequest) (ops.List[ops.FileEvent], error)
	Jobs(context.Context, ops.Actor, string, store.PageRequest) (ops.List[ops.Job], error)
	Processes(context.Context, ops.Actor, string) ([]ops.Process, error)
	Containers(context.Context, ops.Actor, string) ([]ops.Container, error)
	Firewall(context.Context, ops.Actor) (ops.Firewall, error)
	Explain(context.Context, ops.Actor, string, string, uint16) (policy.Explanation, error)
	Bans(context.Context, ops.Actor, store.PageRequest) (ops.List[ops.Ban], error)
	Readiness(context.Context, ops.Actor) (ops.Readiness, error)
	Changes(context.Context, ops.Actor, ops.ChangeQuery) ([]ops.Change, error)
	Suggestions(context.Context, ops.Actor) ([]policy.Suggestion, error)
	Preview(context.Context, ops.Actor, []policy.Rule, []string, string) (ops.Preview, error)
	CreateProposal(context.Context, ops.Actor, string, json.RawMessage, string) (ops.Proposal, error)
	BanTemporarily(context.Context, ops.Actor, string, string, time.Duration) (ops.BanResult, error)
	FreezeWorkload(context.Context, ops.Actor, string, string, string) (string, error)
	AcknowledgeIncident(context.Context, ops.Actor, string, string) error
	RunCheck(context.Context, ops.Actor, string, string) (string, error)
	RecordAICall(context.Context, ops.Actor, string, string, string) error
}

type tool struct {
	name, level, desc string
	params            []param
	// fleet tools describe every server, so a client limited to some of them
	// does not get them.
	fleet                   bool
	destructive, idempotent bool
	// keep are paths of this tool's result that are not server data.
	keep []string
	run  func(context.Context, Ops, ops.Actor, args) (any, error)
}

func (t *tool) visible(a ops.Actor) bool {
	if levelRank[a.Level] < levelRank[t.level] || t.fleet && len(a.ServerIDs) > 0 {
		return false
	}
	if t.level == store.AIAct {
		return slices.Contains(a.Tools, t.name)
	}
	return len(a.Tools) == 0 || slices.Contains(a.Tools, t.name)
}

func (t *tool) definition() *sdk.Tool {
	no := false
	destructive := t.destructive
	return &sdk.Tool{Name: t.name, Description: t.desc, InputSchema: schema(t.params),
		Annotations: &sdk.ToolAnnotations{ReadOnlyHint: t.level == store.AIRead, IdempotentHint: t.level == store.AIRead || t.idempotent,
			DestructiveHint: &destructive, OpenWorldHint: &no}}
}

// actNames are the tools of level act, which ops records itself when they run.
var actNames = []string{"ban_ip_temporarily", "freeze_workload", "acknowledge_incident", "run_check"}

func isAct(name string) bool { return slices.Contains(actNames, name) }

const (
	defaultLimit = 20
	maxLimit     = 50
	idPattern    = `^[A-Za-z0-9_.:-]+$`
)

var (
	serverID   = str("server_id", "Server ID from list_servers.", 64).need().matching(idPattern)
	anyServer  = str("server_id", "Only this server.", 64).matching(idPattern)
	incidentID = str("incident_id", "Incident ID from list_incidents.", 64).need().matching(idPattern)
	limit      = integer("limit", "Items per page, default 20.", 1, maxLimit)
	cursor     = str("cursor", "next_cursor of the previous page.", 200).matching(`^[A-Za-z0-9_+/=.:|-]*$`)
	reason     = str("reason", "Why, with the evidence. Shown to the person who decides.", 500).need()
	rules      = param{name: "rules", desc: "The complete editable rule table, not only the changed rules. Start from get_firewall_policy.",
		kind: kRules, required: true, max: 500}
	workload = str("workload", `"container:<id>" or a unit name such as "app.service".`, 220).need().matching(`^[A-Za-z0-9_.@:-]+$`)
)

func page(a args) store.PageRequest {
	return store.PageRequest{Limit: a.num("limit", defaultLimit), Cursor: a.str("cursor")}
}

// slice pages a list that ops returns whole. Its cursor is an offset.
func slice[T any](list []T, a args) (ops.List[T], error) {
	out := ops.List[T]{Items: []T{}}
	from := 0
	if c := a.str("cursor"); c != "" {
		n, err := strconv.Atoi(c)
		if err != nil || n < 0 {
			return out, badArg("unknown cursor")
		}
		from = min(n, len(list))
	}
	to := min(from+a.num("limit", defaultLimit), len(list))
	out.Items = append(out.Items, list[from:to]...)
	if to < len(list) {
		out.NextCursor = strconv.Itoa(to)
	}
	return out, nil
}

// inScope refuses a server the client was not given; ops refuses it again.
func inScope(a ops.Actor, ids ...string) error {
	for _, id := range ids {
		if id != "" && len(a.ServerIDs) > 0 && !slices.Contains(a.ServerIDs, id) {
			return ops.ErrNotFound
		}
	}
	return nil
}

// read defines a read tool.
func read(name, desc string, run func(context.Context, Ops, ops.Actor, args) (any, error), params ...param) *tool {
	return &tool{name: name, level: store.AIRead, desc: desc, params: params, run: run}
}

// events defines a paged list of one server's records.
func events[T any](name, desc string, list func(Ops, context.Context, ops.Actor, string, store.PageRequest) (ops.List[T], error)) *tool {
	return read(name, desc, func(ctx context.Context, o Ops, a ops.Actor, in args) (any, error) {
		return list(o, ctx, a, in.str("server_id"), page(in))
	}, serverID, limit, cursor)
}

// propose defines a tool that asks a person to approve action.
func propose(name, desc, action string, fields []string, params ...param) *tool {
	return &tool{name: name, level: store.AIPropose, params: append(params, reason),
		desc: desc + " Only creates a request that a person must approve within 30 minutes.",
		run: func(ctx context.Context, o Ops, a ops.Actor, in args) (any, error) {
			return o.CreateProposal(ctx, a, action, in.pick(fields...), in.str("reason"))
		}}
}

func manual(name, desc, action string, target param) *tool {
	return propose(name, desc+" Warden cannot do it itself: the person gets instructions.", action,
		[]string{"server_id", "target"}, serverID, target.need())
}

func (t *tool) wholeFleet() *tool { t.fleet = true; return t }

func act(name, desc string, destructive bool, run func(context.Context, Ops, ops.Actor, args) (any, error), params ...param) *tool {
	return &tool{name: name, level: store.AIAct, desc: desc, params: params, destructive: destructive, run: run}
}

func ruleArg(a args) []policy.Rule { v, _ := a["rules"].([]policy.Rule); return v }

var toolName = regexp.MustCompile(`^[a-z0-9_]{1,30}$`)

// call runs one tool call and records it.
func (s *Server) call(ctx context.Context, actor ops.Actor, visible map[string]*tool, name string,
	raw json.RawMessage) (*sdk.CallToolResult, error) {
	t := visible[name]
	if t == nil {
		logged := "unknown_tool"
		if toolName.MatchString(name) && slices.ContainsFunc(catalogue, func(t *tool) bool { return t.name == name }) {
			logged = name
		}
		s.record(ctx, actor, logged, raw, ops.CodeForbidden)
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "unknown tool"}
	}
	in, err := decodeArgs(t.params, raw)
	var value any
	if err == nil {
		err = inScope(actor, in.str("server_id"))
		if ids, ok := in["server_ids"].([]string); ok && err == nil {
			err = inScope(actor, ids...)
		}
	}
	if err == nil {
		value, err = t.run(ctx, s.cfg.Ops, actor, in)
	}
	var out []byte
	if err == nil {
		out, err = render(value, t.keep)
	}
	code, message := "ok", ""
	var refused *ops.Error
	switch {
	case err == nil:
	case errors.Is(err, errArguments):
		code, message = ops.CodeInvalid, err.Error()
	case errors.As(err, &refused):
		code, message = refused.Code, refused.Message
	case errors.Is(err, errTooLarge):
		code, message = ops.CodeInvalid, err.Error()
	case errors.Is(err, context.DeadlineExceeded):
		code, message = ops.CodeUnavailable, "timed out"
	default:
		s.log.Error("mcp tool", "tool", name, "error", err)
		code, message = "internal", "internal error"
	}
	if recordErr := s.record(ctx, actor, name, raw, code); recordErr != nil && t.level == store.AIRead && err == nil {
		// What cannot be recorded is not handed out. A standby cannot record
		// and may still be read.
		if !errors.Is(recordErr, ops.ErrStandby) {
			code, message, err = "internal", "internal error", recordErr
		}
	}
	if err != nil {
		// Refusals can quote names that servers chose.
		out, _ = json.Marshal(map[string]any{"error": map[string]any{"code": code,
			"untrusted": map[string]any{"message": scrub(message, 300)}}})
	}
	return &sdk.CallToolResult{IsError: err != nil, StructuredContent: json.RawMessage(out),
		Content: []sdk.Content{&sdk.TextContent{Text: string(out)}}}, nil
}

// record logs a call. ops records the act tools it carried out, because their
// limits count those records; refused and failed ones get a name of their own so
// that they are logged without using up a limit.
func (s *Server) record(ctx context.Context, actor ops.Actor, name string, raw json.RawMessage, outcome string) error {
	if isAct(name) {
		if outcome == "ok" {
			return nil
		}
		name += "_failed"
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	err := s.cfg.Ops.RecordAICall(ctx, actor, name, redactArguments(raw), outcome)
	if err != nil && !errors.Is(err, ops.ErrStandby) {
		s.log.Error("record ai call", "tool", name, "error", err)
	}
	return err
}
