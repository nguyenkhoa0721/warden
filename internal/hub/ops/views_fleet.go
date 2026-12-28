package ops

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/core"
	"warden/internal/hub/gateway"
	"warden/internal/hub/store"
	"warden/internal/policy"
)

// servers is a count with its noun.
func servers(n int) string {
	if n == 1 {
		return "1 server"
	}
	return strconv.Itoa(n) + " servers"
}

// visible returns the servers an actor may see, after checking the tool.
func (s *Service) visible(ctx context.Context, a Actor, tool string) ([]store.Server, error) {
	if err := reader(a, tool); err != nil {
		return nil, err
	}
	list, err := s.store.Servers(ctx)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(list, func(v store.Server) bool { return !a.sees(v.ID) }), nil
}

// target returns one server the actor may see. One outside its scope does not
// exist for it.
func (s *Service) target(ctx context.Context, a Actor, tool, id string) (store.Server, error) {
	if err := reader(a, tool); err != nil {
		return store.Server{}, err
	}
	if !a.sees(id) {
		return store.Server{}, ErrNotFound
	}
	v, err := s.store.Server(ctx, id)
	return v, lookup(err)
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func ipStrings(list []netip.Addr) []string {
	out := []string{}
	for _, a := range list {
		out = append(out, a.String())
	}
	return out
}

func serverView(v store.Server, m store.Sample, t gateway.Trusted) Server {
	public, private := ipStrings(t.Public), ipStrings(t.Private)
	// An address the hub sees and no interface carries is a NAT's.
	for _, a := range t.Egress {
		if slices.Contains(t.Public, a) || slices.Contains(t.Private, a) {
			continue
		}
		if a.IsPrivate() {
			private = append(private, a.String())
		} else {
			public = append(public, a.String())
		}
	}
	out := Server{ID: v.ID, Name: v.Name, Status: v.Status, GroupIDs: nonNil(v.GroupIDs), PublicIPs: public,
		PrivateIPs: private, UnconfirmedIPs: nonNil(t.Unconfirmed), MeshIP: v.MeshIP, OS: v.OS, AgentVersion: v.AgentVersion,
		LastSeenAt: timePtr(v.LastSeenAt), CPUPercent: m.CPU, DiskPercent: m.Disk, FirewallMode: v.FirewallMode,
		IsRelay: v.IsRelay, IsController: v.IsController, TrapsEnabled: v.TrapsEnabled, SafeMode: v.SafeMode}
	if m.MemoryTotal > 0 {
		out.MemoryPercent = m.MemoryUsed / m.MemoryTotal * 100
	}
	return out
}

func (s *Service) serverViews(ctx context.Context, list []store.Server) ([]Server, error) {
	var ids []string
	for _, v := range list {
		ids = append(ids, v.ID)
	}
	latest := map[string]store.Sample{}
	if len(ids) > 0 {
		var err error
		if latest, err = s.store.LatestMetrics(ctx, ids); err != nil {
			return nil, err
		}
	}
	// Addresses are judged against the whole fleet, whatever the actor sees.
	all, err := s.store.Servers(ctx)
	if err != nil {
		return nil, err
	}
	trusted, err := s.gw.Trust(ctx, all)
	if err != nil {
		return nil, err
	}
	can, cannot, err := s.notFollowing(ctx, list)
	if err != nil {
		return nil, err
	}
	out := []Server{}
	for _, v := range list {
		view := serverView(v, latest[v.ID], trusted[v.ID])
		if err := s.state(ctx, v.ID, "bans_enforced", &view.BansEnforced); err != nil {
			return nil, err
		}
		is := func(x store.Server) bool { return x.ID == v.ID }
		view.ReenrollNeeded = slices.ContainsFunc(cannot, is)
		view.NotFollowing = view.ReenrollNeeded || slices.ContainsFunc(can, is)
		out = append(out, view)
	}
	return out, nil
}

// Servers lists the fleet.
func (s *Service) Servers(ctx context.Context, a Actor) ([]Server, error) {
	list, err := s.visible(ctx, a, "list_servers")
	if err != nil {
		return nil, err
	}
	return s.serverViews(ctx, list)
}

// state reads the latest state of a kind a server reported into v.
func (s *Service) state(ctx context.Context, serverID, kind string, v any) error {
	raw, _, err := s.store.ServerState(ctx, serverID, kind)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err == nil {
		err = json.Unmarshal(raw, v)
	}
	if err != nil {
		return fmt.Errorf("read %s state: %w", kind, err)
	}
	return nil
}

// Server returns one server's page.
func (s *Service) Server(ctx context.Context, a Actor, id string) (ServerDetail, error) {
	var out ServerDetail
	v, err := s.target(ctx, a, "get_server_health", id)
	if err != nil {
		return out, err
	}
	views, err := s.serverViews(ctx, []store.Server{v})
	if err != nil {
		return out, err
	}
	out.Server, out.PrivateNetwork = views[0], v.PrivateNetwork
	if out.AppSecMode, err = s.appSecMode(ctx, id); err != nil {
		return out, err
	}
	var modules []gateway.ModuleState
	if err := errors.Join(s.state(ctx, id, "modules", &modules), s.state(ctx, id, "ports", &out.ListeningPorts)); err != nil {
		return out, err
	}
	for _, m := range modules {
		row := Module{Name: m.Name, Status: "ok"}
		if !m.Healthy {
			row.Status, row.Error = "error", m.Detail
		}
		out.Modules = append(out.Modules, row)
	}
	var host wardenv1.HostInfo
	if len(v.Host) > 0 && json.Unmarshal(v.Host, &host) == nil {
		out.Host = map[string]any{"hostname": host.Hostname, "kernel": host.Kernel, "arch": host.Arch,
			"cpu_count": host.CpuCount, "memory_bytes": host.MemoryBytes, "has_docker": host.HasDocker,
			"has_coolify": host.HasCoolify, "conflicting_firewalls": strings.Join(host.ConflictingFirewalls, ", ")}
		for _, i := range host.Interfaces {
			out.Interfaces = append(out.Interfaces, Interface{Name: i.GetName(), Addresses: nonNil(i.GetCidrs())})
		}
	}
	return out, nil
}

// ServerMetrics returns the charts of the last span.
func (s *Service) ServerMetrics(ctx context.Context, a Actor, id string, span time.Duration) (Metrics, error) {
	v, err := s.target(ctx, a, "query_metrics", id)
	if err != nil {
		return Metrics{}, err
	}
	if span <= 0 || span > 30*24*time.Hour {
		return Metrics{}, ErrInvalid
	}
	to := s.now()
	series, err := s.store.QueryMetrics(ctx, id, to.Add(-span), to)
	if err != nil {
		return Metrics{}, lookup(err)
	}
	values := func(in []float64) []*float64 {
		out := make([]*float64, len(in))
		for i := range in {
			out[i] = &in[i]
		}
		return out
	}
	out := Metrics{ResolutionSeconds: series.ResolutionSeconds, At: series.At, Series: map[string][]*float64{
		"cpu": values(series.CPU), "memory": values(series.Memory), "disk": values(series.Disk),
		"net_rx": values(series.NetRx), "net_tx": values(series.NetTx), "load1": values(series.Load1),
		"swap": values(series.Swap), "disk_read": values(series.DiskRead), "disk_write": values(series.DiskWrite),
		"steal": values(series.Steal), "inodes": values(series.Inodes)}}
	if out.At == nil {
		out.At = []time.Time{}
	}
	page, err := s.store.Changes(ctx, store.EventFilter{ServerID: id, Since: to.Add(-span)}, store.PageRequest{Limit: store.MaxLimit})
	if err != nil {
		return out, err
	}
	out.Changes = changeViews(page.Items, map[string]string{id: v.Name})
	return out, nil
}

// Containers lists a server's containers.
func (s *Service) Containers(ctx context.Context, a Actor, id string) ([]Container, error) {
	if _, err := s.target(ctx, a, "list_processes", id); err != nil {
		return nil, err
	}
	var list []*wardenv1.ContainerSample
	if err := s.state(ctx, id, "containers", &list); err != nil {
		return nil, err
	}
	out := []Container{}
	for _, c := range list {
		out = append(out, Container{ID: c.GetId(), Status: c.GetState(), CPUPercent: float64(c.GetCpuPercent()),
			MemoryBytes: c.GetMemoryBytes(), Restarts: c.GetRestartCount(), Frozen: c.GetState() == "paused",
			Workload: "container:" + c.GetId(), Untrusted: map[string]string{"name": c.GetName(), "image": c.GetImage()}})
	}
	return out, nil
}

// Processes lists a server's busiest processes.
func (s *Service) Processes(ctx context.Context, a Actor, id string) ([]Process, error) {
	if _, err := s.target(ctx, a, "list_processes", id); err != nil {
		return nil, err
	}
	var list []*wardenv1.ProcessSample
	if err := s.state(ctx, id, "processes", &list); err != nil {
		return nil, err
	}
	out := []Process{}
	for _, p := range list {
		command := p.GetCommand()
		if command == "" {
			command = p.GetName()
		}
		ticks := ""
		if p.GetStartTimeTicks() != 0 {
			ticks = strconv.FormatUint(p.GetStartTimeTicks(), 10)
		}
		out = append(out, Process{PID: p.GetPid(), StartTicks: ticks, CPUPercent: float64(p.GetCpuPercent()), MemoryBytes: p.GetMemoryBytes(),
			Untrusted: map[string]string{"user": p.GetUser(), "command": command}})
	}
	return out, nil
}

// events pages through one category of a server's events.
func (s *Service) events(ctx context.Context, a Actor, tool, id, category string, p store.PageRequest) (store.Page[store.Event], error) {
	if _, err := s.target(ctx, a, tool, id); err != nil {
		return store.Page[store.Event]{}, err
	}
	page, err := s.store.Events(ctx, store.EventFilter{ServerID: id, Category: category}, p)
	return page, lookup(err)
}

// Logins lists a server's login attempts, newest first.
func (s *Service) Logins(ctx context.Context, a Actor, id string, p store.PageRequest) (List[Login], error) {
	out := List[Login]{Items: []Login{}}
	page, err := s.events(ctx, a, "list_logins", id, "login", p)
	if err != nil {
		return out, err
	}
	for _, e := range page.Items {
		var result string
		// Use of sudo is kept with the logins and is no attempt to sign in.
		if e.Kind == core.EventSudo {
			continue
		}
		switch e.Kind {
		case core.EventLoginSucceeded:
			result = "success"
		case core.EventLoginFailed:
			result = "failure"
		case core.EventLoginEnded:
			result = "ended"
		default:
			result = "other"
		}
		out.Items = append(out.Items, Login{ID: e.ID, At: e.At, Result: result, Untrusted: map[string]string{
			"user": e.Attributes[core.AttrUser], "source_ip": e.Attributes[core.AttrSourceIP],
			"method": e.Attributes[core.AttrMethod]}})
	}
	out.NextCursor = page.NextCursor
	return out, nil
}

// Files lists changes to watched files.
func (s *Service) Files(ctx context.Context, a Actor, id string, p store.PageRequest) (List[FileEvent], error) {
	out := List[FileEvent]{Items: []FileEvent{}}
	page, err := s.events(ctx, a, "list_file_changes", id, "file", p)
	if err != nil {
		return out, err
	}
	for _, e := range page.Items {
		out.Items = append(out.Items, FileEvent{ID: e.ID, At: e.At, Kind: e.Kind, Untrusted: map[string]string{
			"path": e.Attributes[core.AttrPath], "sha256": e.Attributes[core.AttrSHA256],
			"old_sha256": e.Attributes[core.AttrOldSHA256]}})
	}
	out.NextCursor = page.NextCursor
	return out, nil
}

// Jobs lists scheduled jobs seen on a server.
func (s *Service) Jobs(ctx context.Context, a Actor, id string, p store.PageRequest) (List[Job], error) {
	out := List[Job]{Items: []Job{}}
	page, err := s.events(ctx, a, "list_scheduled_jobs", id, "job", p)
	if err != nil {
		return out, err
	}
	for _, e := range page.Items {
		out.Items = append(out.Items, Job{ID: e.ID, Kind: e.Kind, Untrusted: map[string]string{
			"name": e.Subject, "schedule": e.Attributes["schedule"], "command": e.Attributes[core.AttrCommand],
			"user": e.Attributes[core.AttrUser], "path": e.Attributes[core.AttrPath], "sha256": e.Attributes[core.AttrSHA256]}})
	}
	out.NextCursor = page.NextCursor
	return out, nil
}

// AddServer creates a server and its one-time enrollment command.
func (s *Service) AddServer(ctx context.Context, a Actor, name string, groupIDs []string) (AddedServer, error) {
	var out AddedServer
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return out, err
	}
	if name == "" || name != clean(name, 64) || len(groupIDs) > 50 {
		return out, invalid("Server name is not valid")
	}
	if s.cfg.CAFingerprint == ([32]byte{}) {
		return out, unavailable("The hub CA fingerprint is not configured")
	}
	v, err := s.store.CreateServer(ctx, name, groupIDs)
	if err != nil {
		return out, lookup(err)
	}
	secret := make([]byte, 32)
	rand.Read(secret)
	token := base64.RawURLEncoding.EncodeToString(secret)
	expires, err := s.store.CreateEnrollmentToken(ctx, v.ID, token)
	if err != nil {
		return out, lookup(err)
	}
	if err := s.audit(ctx, a, "server.add", v.ID, name); err != nil {
		return out, err
	}
	s.changed("server", v.ID)
	return AddedServer{ServerID: v.ID, ExpiresAt: expires,
		InstallCommand: "curl -fsSL " + s.cfg.HubURL + "/install.sh | sudo sh -s -- --token " + token +
			" --ca-fingerprint " + hex.EncodeToString(s.cfg.CAFingerprint[:])}, nil
}

// UpdateServer edits a server.
func (s *Service) UpdateServer(ctx context.Context, a Actor, id string, p ServerPatch) error {
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return err
	}
	if p.Name != nil && (*p.Name == "" || *p.Name != clean(*p.Name, 64)) ||
		p.PrivateNetwork != nil && *p.PrivateNetwork != clean(*p.PrivateNetwork, 64) {
		return ErrInvalid
	}
	if len(p.ConfirmIPs) > 64 {
		return ErrInvalid
	}
	if err := s.store.UpdateServer(ctx, id, store.ServerEdit{Name: p.Name, GroupIDs: p.GroupIDs,
		PrivateNetwork: p.PrivateNetwork, IsController: p.IsController}); err != nil {
		return lookup(err)
	}
	// After the edit, so that addresses are judged in the network just chosen.
	if len(p.ConfirmIPs) > 0 {
		err := s.gw.ConfirmAddresses(ctx, id, p.ConfirmIPs)
		if errors.Is(err, gateway.ErrAddressRefused) {
			return conflict("%s", clean(strings.TrimPrefix(err.Error(), "gateway: address refused: "), 200))
		}
		if err != nil {
			return lookup(err)
		}
	}
	s.changed("server", id)
	raw, _ := json.Marshal(p)
	return s.audit(ctx, a, "server.update", id, string(raw))
}

// DeleteServer revokes a server's certificates and forgets it.
func (s *Service) DeleteServer(ctx context.Context, a Actor, id string) error {
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return err
	}
	v, err := s.store.Server(ctx, id)
	if err != nil {
		return lookup(err)
	}
	// Forgetting an isolated server would also forget that it must stay cut off.
	if v.Status == store.ServerIsolated {
		return conflict("Lift the isolation before deleting")
	}
	if err := s.deletable(ctx, v); err != nil {
		return err
	}
	if err := s.audit(ctx, a, "server.delete", id, v.Name); err != nil {
		return err
	}
	if err := s.store.RevokeCertificates(ctx, id); err != nil {
		return lookup(err)
	}
	s.gw.Disconnect(id)
	if err := s.store.DeleteServer(ctx, id); err != nil {
		return lookup(err)
	}
	s.gw.Forget(id)
	s.changed("server", id)
	return nil
}

// deletable refuses to forget a server that other servers' firewalls or meshes
// still name. Removing it there needs an approval, so that comes first.
func (s *Service) deletable(ctx context.Context, v store.Server) error {
	if v.IsController {
		return conflict("The server is marked as a management server, and every firewall keeps a path in for it: unmark it first")
	}
	relays, err := s.store.Relays(ctx)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(relays, func(r store.Relay) bool { return r.ServerID == v.ID && r.Enabled }) {
		return conflict("The server is relaying traffic: turn off relaying first")
	}
	cur, err := s.store.CurrentPolicy(ctx)
	if err != nil {
		return err
	}
	open, err := s.store.PathMigrations(ctx)
	if err != nil {
		return err
	}
	names := func(e policy.Endpoint) bool {
		return e.Type == policy.EndpointServer && e.Value == v.ID ||
			e.Type == policy.EndpointGroup && slices.Contains(v.GroupIDs, e.Value)
	}
	for _, r := range expectedRules(cur.Rules, open) {
		if slices.ContainsFunc(r.Sources, names) || slices.ContainsFunc(r.Targets, names) {
			return conflict("Rule %s still refers to this server: remove the rule and apply the firewall first", clean(r.Name, 100))
		}
	}
	return nil
}

func scopedIDs(a Actor, ids []string) []string {
	return nonNil(slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return !a.sees(id) }))
}

// Groups lists the groups.
func (s *Service) Groups(ctx context.Context, a Actor) ([]Group, error) {
	if err := reader(a, "list_servers"); err != nil {
		return nil, err
	}
	list, err := s.store.Groups(ctx)
	if err != nil {
		return nil, err
	}
	out := []Group{}
	for _, g := range list {
		out = append(out, Group{g.ID, g.Name, scopedIDs(a, g.ServerIDs)})
	}
	return out, nil
}

// CreateGroup adds a group.
func (s *Service) CreateGroup(ctx context.Context, a Actor, name string) (Group, error) {
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return Group{}, err
	}
	if name == "" || name != clean(name, 64) {
		return Group{}, ErrInvalid
	}
	g, err := s.store.CreateGroup(ctx, name)
	if err != nil {
		return Group{}, lookup(err)
	}
	return Group{g.ID, g.Name, nonNil(g.ServerIDs)}, s.audit(ctx, a, "group.add", g.ID, name)
}

// UpdateGroup renames a group or sets its members. Rules naming the group take
// effect on servers only through the next approved firewall change.
func (s *Service) UpdateGroup(ctx context.Context, a Actor, id string, name *string, serverIDs *[]string) error {
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return err
	}
	if name != nil && (*name == "" || *name != clean(*name, 64)) || serverIDs != nil && len(*serverIDs) > 500 {
		return ErrInvalid
	}
	if err := s.store.UpdateGroup(ctx, id, name, serverIDs); err != nil {
		return lookup(err)
	}
	return s.audit(ctx, a, "group.update", id, "")
}

// DeleteGroup removes a group.
func (s *Service) DeleteGroup(ctx context.Context, a Actor, id string) error {
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return err
	}
	// A rule naming a group that is gone would silently stop matching anything.
	used, err := s.ruleGroups(ctx)
	if err != nil {
		return err
	}
	if used[id] {
		return conflict("A firewall rule still uses this group: remove it from the rule and apply the firewall first")
	}
	if err := s.store.DeleteGroup(ctx, id); err != nil {
		return lookup(err)
	}
	return s.audit(ctx, a, "group.delete", id, "")
}

// Overview returns the front page.
func (s *Service) Overview(ctx context.Context, a Actor) (Overview, error) {
	out := Overview{OpenIncidents: []Incident{}, Attention: []Attention{}}
	list, err := s.visible(ctx, a, "list_servers")
	if err != nil {
		return out, err
	}
	attention := func(level, text, href string) { out.Attention = append(out.Attention, Attention{level, text, href}) }
	views, err := s.serverViews(ctx, list)
	if err != nil {
		return out, err
	}
	unconfirmed := map[string][]string{}
	for _, v := range views {
		unconfirmed[v.ID] = v.UnconfirmedIPs
	}
	uncovered, err := s.uncovered(ctx, list)
	if err != nil {
		return out, err
	}
	for _, text := range uncovered {
		attention("danger", text, "/firewall")
	}
	observing := 0
	for _, v := range list {
		out.Servers.Total++
		switch v.Status {
		case store.ServerOnline:
			out.Servers.Online++
		case store.ServerOffline:
			out.Servers.Offline++
			attention("warning", "Server "+v.Name+" is offline", "/servers/"+v.ID)
		case store.ServerIsolated:
			out.Servers.Isolated++
			attention("danger", "Server "+v.Name+" is isolated", "/servers/"+v.ID)
		}
		if ips := unconfirmed[v.ID]; len(ips) > 0 {
			attention("warning", "Server "+v.Name+" has unconfirmed addresses, the firewall is not open for them: "+strings.Join(ips, ", "), "/servers/"+v.ID)
		}
		if v.SafeMode {
			attention("danger", "The agent on "+v.Name+" is in safe mode", "/servers/"+v.ID)
		}
		if v.Status != store.ServerPending && v.FirewallMode != "enforce" {
			observing++
		}
	}
	incidents, err := s.Incidents(ctx, a, IncidentFilter{Statuses: []string{store.IncidentOpen}}, store.PageRequest{Limit: 20})
	if err != nil && !errors.Is(err, ErrForbidden) {
		return out, err
	}
	if incidents.Items != nil {
		out.OpenIncidents = incidents.Items
	}
	proposals, err := s.store.Proposals(ctx, store.ProposalPending, store.PageRequest{Limit: store.MaxLimit})
	if err != nil {
		return out, err
	}
	out.PendingProposals = len(proposals.Items)
	bans, err := s.store.ActiveBans(ctx)
	if err != nil {
		return out, err
	}
	for _, b := range bans {
		if s.now().Sub(b.CreatedAt) < 24*time.Hour {
			out.Bans24h++
		}
	}
	if paused, err := s.gw.BansPaused(ctx); err != nil {
		return out, err
	} else if !paused.IsZero() {
		attention("danger", "Automatic ban sharing is paused", "/bans")
	}
	if observing > 0 {
		attention("info", servers(observing)+" in observe mode: nothing is blocked there, banned addresses included", "/firewall")
	}
	return out, nil
}
