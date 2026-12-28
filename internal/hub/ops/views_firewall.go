package ops

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/gateway"
	"warden/internal/hub/store"
	"warden/internal/policy"
)

const (
	trafficWindow   = 14 * 24 * time.Hour
	maxObservations = 50_000
)

// observations reads what servers were seen to accept. Under enforcement a
// blocked connection never arrived, so it is no evidence of what is needed.
func (s *Service) observations(ctx context.Context, serverIDs []string) ([]policy.Observation, error) {
	var out []policy.Observation
	since := s.now().Add(-trafficWindow)
	for _, id := range serverIDs {
		v, err := s.store.Server(ctx, id)
		if err != nil {
			return nil, lookup(err)
		}
		read := s.store.TrafficSince
		if v.FirewallMode == "enforce" {
			read = s.store.AllowedTrafficSince
		}
		rows, err := read(ctx, id, since)
		if err != nil {
			return nil, lookup(err)
		}
		for _, t := range rows {
			source, err := netip.ParseAddr(t.SourceIP)
			if err != nil || len(out) >= maxObservations {
				continue
			}
			out = append(out, policy.Observation{ServerID: id, Source: source, Protocol: t.Protocol, Port: t.Port,
				Path: t.Path, Connections: t.Connections, FirstSeen: t.FirstSeen, LastSeen: t.LastSeen})
		}
	}
	return out, nil
}

// outdatedAdminLists names the servers whose reported ruleset lets other
// administrator addresses in than a ruleset compiled now would.
func outdatedAdminLists(f policy.Fleet, states []store.ServerFirewall) map[string]bool {
	out := map[string]bool{}
	want := policy.AdminCIDRs(f)
	for _, state := range states {
		spec := new(wardenv1.FirewallSpec)
		if proto.Unmarshal(state.Spec, spec) != nil || spec.GetProtected() == nil {
			continue
		}
		if !slices.Equal(spec.GetProtected().GetAdminCidrs(), want) {
			out[state.ServerID] = true
		}
	}
	return out
}

// outdatedServerLists names the servers whose reported ruleset lists other
// server addresses than a ruleset compiled now would.
func outdatedServerLists(f policy.Fleet, states []store.ServerFirewall) map[string]bool {
	out := map[string]bool{}
	for _, state := range states {
		spec := new(wardenv1.FirewallSpec)
		if proto.Unmarshal(state.Spec, spec) != nil || spec.GetProtected() == nil {
			continue
		}
		if !slices.Equal(spec.GetProtected().GetServerCidrs(), policy.ServerCIDRs(f, state.ServerID)) {
			out[state.ServerID] = true
		}
	}
	return out
}

// wholeFleet refuses an AI client limited to some servers: the table and what
// follows from it describe all of them.
func (s *Service) wholeFleet(ctx context.Context, a Actor, tool string) (policy.Fleet, []store.Server, error) {
	if err := reader(a, tool); err != nil {
		return policy.Fleet{}, nil, err
	}
	if a.scoped() {
		return policy.Fleet{}, nil, forbidden("A client limited to some servers cannot read system-wide data")
	}
	return s.gw.Fleet(ctx)
}

// Firewall returns the policy and each server's state.
func (s *Service) Firewall(ctx context.Context, a Actor) (Firewall, error) {
	out := Firewall{Rules: []policy.Rule{}, Protected: []policy.Rule{}, Servers: []ServerFirewall{}}
	fleet, servers, err := s.wholeFleet(ctx, a, "get_firewall_policy")
	if err != nil {
		return out, err
	}
	cur, err := s.store.CurrentPolicy(ctx)
	if err != nil {
		return out, err
	}
	out.Version = cur.Version
	out.Rules = append(out.Rules, cur.Rules...)
	out.Protected = append(out.Protected, policy.ProtectedRules(fleet)...)
	states, err := s.store.ServerFirewalls(ctx)
	if err != nil {
		return out, err
	}
	outdated, oldAdmins := outdatedServerLists(fleet, states), outdatedAdminLists(fleet, states)
	for _, v := range servers {
		if v.Status == store.ServerPending {
			continue
		}
		row := ServerFirewall{ServerID: v.ID, Mode: v.FirewallMode, Conflicts: []string{}}
		if i := slices.IndexFunc(states, func(f store.ServerFirewall) bool { return f.ServerID == v.ID }); i >= 0 {
			row.Revision, row.InSync, row.Conflicts = states[i].Revision, states[i].InSync, nonNil(states[i].Conflicts)
		}
		row.ServerListOutdated, row.AdminListOutdated = outdated[v.ID], oldAdmins[v.ID]
		out.Servers = append(out.Servers, row)
	}
	return out, nil
}

// Preview shows what a rule table would change and block.
func (s *Service) Preview(ctx context.Context, a Actor, rules []policy.Rule, only []string, mode string) (Preview, error) {
	out := Preview{Changes: []policy.ServerDiff{}, Observed: []Observed{}, Warnings: []policy.Warning{}, WouldBlock: []Blocked{}}
	fleet, servers, err := s.wholeFleet(ctx, a, "simulate_firewall_change")
	if err != nil {
		return out, err
	}
	if len(rules) > 500 || len(only) > 500 {
		return out, ErrInvalid
	}
	cur, err := s.store.CurrentPolicy(ctx)
	if err != nil {
		return out, err
	}
	open, err := s.store.PathMigrations(ctx)
	if err != nil {
		return out, err
	}
	rules = editable(rules)
	revision := uint64(s.now().Unix())
	old, err := compile(fleet, expectedRules(cur.Rules, open), revision)
	if err != nil {
		return out, err
	}
	// The mode asked for, so that turning blocking on is not "no change".
	next, _, err := withModes(fleet, only, mode)
	if err != nil {
		return out, err
	}
	specs, err := compile(next, expectedRules(rules, open), revision)
	if err != nil {
		return out, err
	}
	out.Changes = append(out.Changes, policy.Diff(next, old, specs)...)
	out.Warnings = append(out.Warnings, blockingOff(fleet, next)...)
	out.Warnings = append(out.Warnings, policy.Warnings(next, rules)...)
	if err := policy.CheckLockout(next, specs); err != nil {
		out.Warnings = append(out.Warnings, policy.Warning{Level: "danger", Text: "This change would lock you out of admin access: " + err.Error(),
			Reason: lockoutReason(err)})
	}
	var ids []string
	for _, v := range servers {
		if v.Status != store.ServerPending {
			ids = append(ids, v.ID)
		}
	}
	if len(only) > 0 {
		ids = slices.DeleteFunc(ids, func(id string) bool { return !slices.Contains(only, id) })
	}
	observations, err := s.observations(ctx, ids)
	if err != nil {
		return out, err
	}
	if err := s.closingWarnings(ctx, ids, old, specs, next, &out.Warnings); err != nil {
		return out, err
	}
	for _, v := range servers {
		if slices.Contains(ids, v.ID) {
			out.Observed = append(out.Observed, Observed{ServerID: v.ID, Seconds: int64(s.now().Sub(v.CreatedAt).Seconds())})
		}
	}
	for _, b := range policy.Simulate(observations, specs) {
		if len(out.WouldBlock) >= 1000 {
			break
		}
		out.WouldBlock = append(out.WouldBlock, Blocked{ServerID: b.ServerID, Source: b.Source, Port: b.Port,
			Protocol: b.Protocol, Connections: b.Connections, LastSeenAt: b.LastSeenAt})
	}
	return out, nil
}

// PolicyVersions lists saved rule tables.
func (s *Service) PolicyVersions(ctx context.Context, a Actor, p store.PageRequest) (PolicyHistory, error) {
	out := PolicyHistory{Items: []PolicyVersion{}, Attempts: []PolicyAttempt{}}
	if _, _, err := s.wholeFleet(ctx, a, "get_firewall_policy"); err != nil {
		return out, err
	}
	page, err := s.store.PolicyVersions(ctx, p)
	if err != nil {
		return out, lookup(err)
	}
	for _, v := range page.Items {
		out.Items = append(out.Items, PolicyVersion{Version: v.Version, CreatedAt: v.CreatedAt, Actor: v.Author, Summary: v.Comment})
	}
	out.NextCursor = page.NextCursor
	if p.Cursor == "" {
		out.Attempts, err = s.undone(ctx)
	}
	return out, err
}

// undone lists the firewall changes that did not stay, newest first. They are
// history only: there is no version to go back to.
func (s *Service) undone(ctx context.Context) ([]PolicyAttempt, error) {
	out := []PolicyAttempt{}
	page, err := s.store.Operations(ctx, []string{store.OpRolledBack, store.OpFailed}, store.PageRequest{Limit: 100})
	if err != nil {
		return out, lookup(err)
	}
	for _, op := range page.Items {
		if op.Action != "firewall.apply" && op.Action != "path.switch" && op.Action != "path.close_old" || len(out) >= 20 {
			continue
		}
		v := PolicyAttempt{OperationID: op.ID, CreatedAt: op.CreatedAt, Actor: op.Actor, Summary: op.Summary, Status: op.Status}
		if st, err := s.loadState(ctx, op.ID); err == nil {
			v.UndoneBy = st.UndoneBy
		}
		// Nobody asked: a server could not apply it or did not keep it.
		for _, server := range op.Servers {
			if v.UndoneBy == "" && server.Error != "" {
				name := server.ServerID
				if x, err := s.store.Server(ctx, server.ServerID); err == nil {
					name = x.Name
				}
				v.UndoneBy = clean(name+": "+server.Error, 300)
			}
		}
		out = append(out, v)
	}
	return out, nil
}

// PolicyVersion returns one saved table with its rules.
func (s *Service) PolicyVersion(ctx context.Context, a Actor, version int) (PolicyVersion, error) {
	if _, _, err := s.wholeFleet(ctx, a, "get_firewall_policy"); err != nil {
		return PolicyVersion{}, err
	}
	v, err := s.store.Policy(ctx, version)
	if err != nil {
		return PolicyVersion{}, lookup(err)
	}
	return PolicyVersion{Version: v.Version, CreatedAt: v.CreatedAt, Actor: v.Author, Summary: v.Comment, Rules: v.Rules}, nil
}

// fingerprintOf names a suggestion across runs. It has one source and target.
func fingerprintOf(x policy.Suggestion) string {
	var parts []string
	for _, e := range slices.Concat(x.Rule.Sources, x.Rule.Targets) {
		parts = append(parts, string(e.Type)+":"+e.Value)
	}
	return x.Kind + "|" + strings.Join(parts, "|") + "|" + x.Rule.Protocol + "|" + x.Rule.Ports + "|" + string(x.Rule.Path)
}

// Suggestions lists the pending rule suggestions.
func (s *Service) Suggestions(ctx context.Context, a Actor) ([]policy.Suggestion, error) {
	if _, _, err := s.wholeFleet(ctx, a, "list_firewall_suggestions"); err != nil {
		return nil, err
	}
	list, err := s.store.Suggestions(ctx)
	if err != nil {
		return nil, err
	}
	out := []policy.Suggestion{}
	for _, x := range list {
		if x.Status == store.SuggestionPending {
			out = append(out, policy.Suggestion{ID: x.ID, Kind: x.Kind, Rule: x.Rule, Evidence: x.Evidence,
				Connections: x.Connections, LastSeenAt: x.LastSeenAt})
		}
	}
	return out, nil
}

// DismissSuggestion hides a suggestion for good.
func (s *Service) DismissSuggestion(ctx context.Context, a Actor, id string) error {
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return err
	}
	if err := s.store.SetSuggestionStatus(ctx, id, store.SuggestionDismissed); err != nil {
		return lookup(err)
	}
	return s.audit(ctx, a, "suggestion.dismiss", id, "")
}

// RefreshSuggestions recomputes them from observed traffic.
func (s *Service) RefreshSuggestions(ctx context.Context) error {
	if err := s.writable(ctx); err != nil {
		return err
	}
	fleet, servers, err := s.gw.Fleet(ctx)
	if err != nil {
		return err
	}
	var ids []string
	for _, v := range servers {
		if v.Status != store.ServerPending {
			ids = append(ids, v.ID)
		}
	}
	observations, err := s.observations(ctx, ids)
	if err != nil {
		return err
	}
	var rows []store.Suggestion
	for _, x := range policy.Suggest(observations, fleet) {
		rows = append(rows, store.Suggestion{ID: x.ID, Fingerprint: fingerprintOf(x), Kind: x.Kind, Rule: x.Rule,
			Evidence: x.Evidence, Connections: x.Connections, LastSeenAt: x.LastSeenAt, Status: store.SuggestionPending})
	}
	return lookup(s.store.SaveSuggestions(ctx, rows))
}

// Blocked lists recently blocked connections; serverID empty means every
// server. A server in observe mode reports what it would have dropped.
func (s *Service) Blocked(ctx context.Context, a Actor, serverID string, p store.PageRequest) (List[Blocked], error) {
	out := List[Blocked]{Items: []Blocked{}}
	if err := reader(a, "get_firewall_policy"); err != nil {
		return out, err
	}
	if serverID == "" && a.scoped() || serverID != "" && !a.sees(serverID) {
		return out, ErrNotFound
	}
	page, err := s.store.BlockedConnections(ctx, serverID, p)
	if err != nil {
		return out, lookup(err)
	}
	for _, t := range page.Items {
		out.Items = append(out.Items, Blocked{ServerID: t.ServerID, Source: t.SourceIP, Port: t.Port,
			Protocol: t.Protocol, Connections: t.Connections, LastSeenAt: t.LastSeen})
	}
	out.NextCursor = page.NextCursor
	return out, nil
}

// Connections returns the connection map.
func (s *Service) Connections(ctx context.Context, a Actor) (Connections, error) {
	out := Connections{Nodes: []Node{}, Edges: []Edge{}}
	fleet, servers, err := s.wholeFleet(ctx, a, "get_firewall_policy")
	if err != nil {
		return out, err
	}
	for _, v := range servers {
		out.Nodes = append(out.Nodes, Node{ID: v.ID, Name: v.Name, IsRelay: v.IsRelay, Status: v.Status})
	}
	links, err := s.store.MeshLinks(ctx)
	if err != nil {
		return out, err
	}
	for _, l := range links {
		e := Edge{From: l.ServerA, To: l.ServerB, Path: "wireguard", Route: l.Route, LatencyMS: l.LatencyMS, Status: l.Status}
		if l.ActivePath != "direct" {
			e.RelayID = l.ActivePath
		}
		out.Edges = append(out.Edges, e)
	}
	cur, err := s.store.CurrentPolicy(ctx)
	if err != nil {
		return out, err
	}
	open, err := s.store.PathMigrations(ctx)
	if err != nil {
		return out, err
	}
	members := func(list []policy.Endpoint) []string {
		var ids []string
		for _, v := range fleet.Servers {
			if slices.ContainsFunc(list, func(e policy.Endpoint) bool {
				return e.Type == policy.EndpointServer && v.ID == e.Value ||
					e.Type == policy.EndpointGroup && slices.Contains(v.GroupIDs, e.Value)
			}) {
				ids = append(ids, v.ID)
			}
		}
		return ids
	}
	seen := map[[2]string]bool{}
	for _, r := range expectedRules(cur.Rules, open) {
		if r.Path != policy.PathIP {
			continue
		}
		for _, from := range members(r.Sources) {
			for _, to := range members(r.Targets) {
				if key := [2]string{from, to}; from != to && !seen[key] && len(out.Edges) < 5000 {
					seen[key] = true
					out.Edges = append(out.Edges, Edge{From: from, To: to, Path: "ip", Route: "direct", Status: "allowed"})
				}
			}
		}
	}
	return out, nil
}

// Explain says why one server can or cannot reach another.
func (s *Service) Explain(ctx context.Context, a Actor, from, to string, port uint16) (policy.Explanation, error) {
	fleet, _, err := s.wholeFleet(ctx, a, "explain_connection")
	if err != nil {
		return policy.Explanation{}, err
	}
	cur, err := s.store.CurrentPolicy(ctx)
	if err != nil {
		return policy.Explanation{}, err
	}
	open, err := s.store.PathMigrations(ctx)
	if err != nil {
		return policy.Explanation{}, err
	}
	return policy.Explain(fleet, expectedRules(cur.Rules, open), clean(from, 100), clean(to, 100), port), nil
}

// TestConnection asks one server to try another and returns the operation.
func (s *Service) TestConnection(ctx context.Context, a Actor, from, to string, port uint16) (string, error) {
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return "", err
	}
	fleet, _, err := s.gw.Fleet(ctx)
	if err != nil {
		return "", err
	}
	find := func(id string) (policy.Server, bool) {
		i := slices.IndexFunc(fleet.Servers, func(v policy.Server) bool { return v.ID == id })
		if i < 0 {
			return policy.Server{}, false
		}
		return fleet.Servers[i], true
	}
	_, okFrom := find(from)
	peer, okTo := find(to)
	if !okFrom || !okTo || port == 0 {
		return "", ErrInvalid
	}
	address := peer.MeshIP
	if !address.IsValid() {
		list := gateway.Addresses(peer)
		if len(list) == 0 {
			return "", conflict("The address of the target server is not known yet")
		}
		address = list[0].Addr()
	}
	if err := s.audit(ctx, a, "connections.test", from, to+" port "+strconv.Itoa(int(port))); err != nil {
		return "", err
	}
	return s.automatic(ctx, a, "connections.test", "Test connection", from, "connection test", func(c *wardenv1.Command) {
		c.Body = &wardenv1.Command_TestPath{TestPath: &wardenv1.TestPath{PeerServerId: to, Address: address.String(), Port: uint32(port)}}
	})
}
