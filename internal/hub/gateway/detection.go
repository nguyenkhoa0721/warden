package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/core"
	"warden/internal/hub/detect"
	"warden/internal/hub/store"
	"warden/internal/policy"
)

// SettingAutoFreeze is "true" when the owner lets the hub freeze workloads.
const SettingAutoFreeze = "detect.auto_freeze"

const (
	freezesPerHour = 3
	// freezeHold is how long a person's unfreeze outranks the detectors.
	freezeHold = 24 * time.Hour
)

func holdKey(serverID string) string { return "internal.freeze_hold." + serverID }

// HoldAutoFreeze stops automatic freezing on a server after a person unfroze
// something there. It covers the whole server because an event names a process
// or container while the person may have named the unit around it, and the hub
// cannot tell that they are the same. Incidents are still raised.
func (g *Gateway) HoldAutoFreeze(ctx context.Context, serverID string) error {
	b, err := json.Marshal(g.now().Add(freezeHold))
	if err == nil {
		err = g.store.SetSetting(ctx, holdKey(serverID), b)
	}
	if err != nil {
		return fmt.Errorf("hold automatic freezing: %w", err)
	}
	return nil
}

// freezeHeld reports whether a hold is running. One that cannot be read counts,
// as freezing against a person's decision is the worse mistake.
func (g *Gateway) freezeHeld(ctx context.Context, serverID string) bool {
	b, err := g.store.Setting(ctx, holdKey(serverID))
	if errors.Is(err, store.ErrNotFound) {
		return false
	}
	var until time.Time
	if err == nil {
		err = json.Unmarshal(b, &until)
	}
	if err != nil {
		g.log.Error("read freeze hold", "server_id", serverID, "error", err)
		return true
	}
	return g.now().Before(until)
}

// TrapKeySettings is what the hub keeps about a planted SSH key.
type TrapKeySettings struct {
	Fingerprint string `json:"fingerprint"`
}

// hubContext answers the detection rules from what the hub has stored, for one
// event.
type hubContext struct {
	g       *Gateway
	ctx     context.Context
	ipKnown bool
	fpKnown bool
	usual   bool
}

func (h hubContext) Source(string, netip.Addr) (bool, bool) { return h.ipKnown, true }
func (h hubContext) KeyKnown(string, string) bool           { return h.fpKnown }

func (h hubContext) UsualHour(string, string, time.Time) bool { return h.usual }

func (h hubContext) IssuedSession(serverID, keyID string, at time.Time) bool {
	s, err := h.g.store.TerminalSessionByCertKeyID(h.ctx, "warden:"+strings.TrimPrefix(keyID, "warden:"))
	return err == nil && s.ServerID == serverID && !at.Before(s.StartedAt.Add(-time.Minute)) && at.Before(s.StartedAt.Add(10*time.Minute))
}

func (h hubContext) Maintenance(serverID string, at time.Time) bool {
	h.g.mu.Lock()
	defer h.g.mu.Unlock()
	return at.Before(h.g.maintenance[serverID])
}

func (h hubContext) Peer(serverID string, ip netip.Addr) (string, string, string, bool) {
	fleet, _, err := h.g.Fleet(h.ctx)
	if err != nil {
		h.g.log.Error("look up a login source", "server_id", serverID, "error", err)
		return "", "", "", false
	}
	peers := peersAt(fleet, serverID, ip)
	if len(peers) == 0 {
		return "", "", "", false
	}
	return peers[0].ID, peers[0].Name, nameOf(fleet, serverID), true
}

// maxPeerMatches bounds how many servers one shared address can accuse.
const maxPeerMatches = 3

// peersAt lists the other servers the reporting one may see at this address.
func peersAt(f policy.Fleet, reporter string, ip netip.Addr) []*policy.Server {
	i := slices.IndexFunc(f.Servers, func(s policy.Server) bool { return s.ID == reporter })
	if i < 0 {
		return nil
	}
	ip = ip.Unmap()
	host := netip.PrefixFrom(ip, ip.BitLen())
	var out []*policy.Server
	for n := range f.Servers {
		if n != i && len(out) < maxPeerMatches && slices.Contains(policy.PeerAddresses(&f.Servers[n], &f.Servers[i]), host) {
			out = append(out, &f.Servers[n])
		}
	}
	return out
}

func nameOf(f policy.Fleet, id string) string {
	for _, s := range f.Servers {
		if s.ID == id {
			return s.Name
		}
	}
	return id
}

// SetMaintenance marks a server as being worked on until the given time.
func (g *Gateway) SetMaintenance(serverID string, until time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.maintenance[serverID] = until
}

func (h hubContext) TrapKey(fingerprint string) bool {
	servers, err := h.g.store.Servers(h.ctx)
	if err != nil || fingerprint == "" {
		return false
	}
	for _, s := range servers {
		if !s.TrapsEnabled {
			continue
		}
		traps, err := h.g.store.Traps(h.ctx, s.ID)
		if err != nil {
			continue
		}
		for _, t := range traps {
			var k TrapKeySettings
			if t.Kind == "ssh_key" && json.Unmarshal(t.Settings, &k) == nil && k.Fingerprint == fingerprint {
				return true
			}
		}
	}
	return false
}

func (h hubContext) TrapUser(serverID, user string) bool {
	traps, err := h.g.store.Traps(h.ctx, serverID)
	return err == nil && slices.ContainsFunc(traps, func(t store.Trap) bool { return t.Kind == "user" && t.Location == user })
}

// BaselineKind maps an event kind to the baseline that accepts it.
func BaselineKind(eventKind string) string {
	switch {
	case strings.HasPrefix(eventKind, "job."):
		return store.BaselineJob
	case eventKind == core.EventPortOpened:
		return store.BaselinePort
	case strings.HasPrefix(eventKind, "file."):
		return store.BaselineFile
	}
	return store.BaselineProcess
}

func (h hubContext) Approved(serverID, kind, subject string) bool {
	if kind == core.EventPortOpened && h.g.inPolicy(h.ctx, serverID, subject) {
		return true
	}
	items, err := h.g.store.Baseline(h.ctx, serverID, BaselineKind(kind))
	return err == nil && slices.ContainsFunc(items, func(i store.BaselineItem) bool { return i.Key == subject })
}

// inPolicy reports whether the ruleset the server says it enforces provides for
// a listener, named "tcp/80" as port events name them.
func (g *Gateway) inPolicy(ctx context.Context, serverID, subject string) bool {
	protocol, number, _ := strings.Cut(subject, "/")
	port, err := strconv.ParseUint(number, 10, 16)
	if err != nil || port == 0 || protocol != "tcp" && protocol != "udp" {
		return false
	}
	states, err := g.store.ServerFirewalls(ctx)
	if err != nil {
		g.log.Error("read firewall state", "server_id", serverID, "error", err)
		return false
	}
	i := slices.IndexFunc(states, func(s store.ServerFirewall) bool { return s.ServerID == serverID })
	spec := new(wardenv1.FirewallSpec)
	if i < 0 || proto.Unmarshal(states[i].Spec, spec) != nil {
		return false
	}
	want, n := wardenv1.Protocol_PROTOCOL_TCP, uint32(port)
	if protocol == "udp" {
		want = wardenv1.Protocol_PROTOCOL_UDP
		if n == spec.GetWireguardPort() || n == spec.GetRelayPort() {
			return true
		}
	} else if n == spec.GetProtected().GetSshPort() {
		return true
	}
	return slices.ContainsFunc(spec.GetRules(), func(r *wardenv1.FirewallRule) bool {
		return r.GetProtocol() == want && slices.ContainsFunc(r.GetPorts(), func(p *wardenv1.PortRange) bool {
			return p.GetFirst() <= n && n <= p.GetLast()
		})
	})
}

func (g *Gateway) contextFor(ctx context.Context, serverID string, e *wardenv1.Event) hubContext {
	h := hubContext{g: g, ctx: ctx, ipKnown: true, fpKnown: true, usual: true}
	if e.GetKind() != core.EventLoginSucceeded {
		return h
	}
	known := func(src store.LoginSource) bool {
		if src.Value == "" {
			return true
		}
		ok, err := g.cfg.Logins.Known(ctx, src)
		if err != nil {
			g.log.Error("read login source", "server_id", serverID, "error", err)
		}
		return ok
	}
	ip, fp := LoginSources(serverID, e.GetAttributes())
	h.ipKnown, h.fpKnown = known(ip), known(fp)
	h.usual = g.usualHour(ctx, serverID, ip.User, e.GetAt().AsTime())
	return h
}

// LoginSources names where a login came from and the key it used.
func LoginSources(serverID string, attrs map[string]string) (ip, fingerprint store.LoginSource) {
	user := attrs[core.AttrUser]
	return store.LoginSource{ServerID: serverID, User: user, Kind: store.SourceIP, Value: attrs[core.AttrSourceIP]},
		store.LoginSource{ServerID: serverID, User: user, Kind: store.SourceFingerprint, Value: attrs[core.AttrFingerprint]}
}

// Vouch records that a person says a login source is theirs.
func (g *Gateway) Vouch(ctx context.Context, src store.LoginSource) error {
	return g.cfg.Logins.Learn(ctx, src)
}

func (g *Gateway) detect(ctx context.Context, serverID string, e *wardenv1.Event) {
	findings := g.engine.Process(serverID, e, g.contextFor(ctx, serverID, e))
	// A login that raised a finding, or that a local user could have written,
	// teaches nothing: only "this was me" does.
	if len(findings) == 0 && e.GetKind() == core.EventLoginSucceeded && detect.Teaches(e) {
		if err := g.LearnHour(ctx, serverID, e.GetAttributes()[core.AttrUser], e.GetAt().AsTime()); err != nil {
			g.log.Error("record login hour", "server_id", serverID, "error", err)
		}
		ip, fp := LoginSources(serverID, e.GetAttributes())
		for _, src := range []store.LoginSource{ip, fp} {
			if src.Value == "" {
				continue
			}
			if _, err := g.store.ObserveLogin(ctx, src, false); err != nil {
				g.log.Error("record login source", "server_id", serverID, "error", err)
			}
		}
	}
	for _, f := range findings {
		if g.file(ctx, f) && f.Freeze {
			g.autoFreeze(ctx, serverID, e)
		}
	}
}

// file adds a finding to its server's incident. It runs under detectMu.
func (g *Gateway) file(ctx context.Context, f detect.Finding) bool {
	inc, ok := g.corr.Add(f)
	if !ok {
		return false
	}
	if err := g.saveIncident(ctx, inc, f.EventID); err != nil {
		g.log.Error("store incident", "server_id", f.ServerID, "error", err)
		return false
	}
	return true
}

const maxPeerBans = 10000

// peerBanned raises an incident when a server wanted another one banned. The
// ban itself goes nowhere: it would cut an app off from its own database.
func (g *Gateway) peerBanned(ctx context.Context, reporter string, fleet policy.Fleet, peer *policy.Server, b *wardenv1.Ban) {
	g.detectMu.Lock()
	defer g.detectMu.Unlock()
	// Agents repeat their bans on every connection.
	key := reporter + "\x00" + b.GetCidr()
	until := b.GetExpiresAt().AsTime()
	if seen, ok := g.peerBans[key]; ok && !until.After(seen.Add(time.Minute)) {
		return
	}
	if len(g.peerBans) >= maxPeerBans {
		clear(g.peerBans)
	}
	g.peerBans[key] = until
	title := fmt.Sprintf("Server %q detected suspicious behaviour from server %q", nameOf(fleet, reporter), peer.Name)
	if reason := clip(b.GetReason(), 100); reason != "" {
		title += fmt.Sprintf(" (%q)", reason)
	}
	g.file(ctx, detect.Finding{
		RuleID: "ban.of_server", Severity: wardenv1.Severity_SEVERITY_CRITICAL, Score: 80,
		ServerID: peer.ID, Subject: reporter, Title: title, At: g.now(),
		Actions: []detect.Action{{Action: "server.isolate", Label: "Isolate server",
			Params: map[string]any{"server_ids": []string{peer.ID}}}},
	})
}

var severities = map[string]wardenv1.Severity{
	"low": wardenv1.Severity_SEVERITY_LOW, "high": wardenv1.Severity_SEVERITY_HIGH, "critical": wardenv1.Severity_SEVERITY_CRITICAL,
}

// saveIncident writes the correlator's view. The store gives incidents their
// own IDs, so the correlator's are mapped to them.
func (g *Gateway) saveIncident(ctx context.Context, inc detect.Incident, eventID string) error {
	row := store.Incident{ServerID: inc.ServerID, Title: inc.Title, Severity: inc.Severity, Score: inc.Score}
	for _, a := range inc.SuggestedActions {
		params, err := json.Marshal(a.Params)
		if err != nil {
			return fmt.Errorf("encode action: %w", err)
		}
		row.SuggestedActions = append(row.SuggestedActions, store.SuggestedAction{Action: a.Action, Label: a.Label, Params: params})
	}
	var ids []string
	if eventID != "" {
		ids = []string{eventID}
	}
	if id := g.incidents[inc.ID]; id != "" {
		old, err := g.store.Incident(ctx, id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if err == nil && old.Status == store.IncidentOpen {
			row.ID = id
			if err := g.store.UpdateIncident(ctx, row, ids); err != nil {
				return err
			}
			if err := g.saveTimeline(ctx, id, inc.Timeline); err != nil {
				return err
			}
			if severities[inc.Severity] > severities[old.Severity] {
				g.notifyIncident(ctx, row)
			}
			g.changed("incident", id)
			return nil
		}
	}
	created, err := g.store.CreateIncident(ctx, row, ids)
	if err != nil {
		return err
	}
	if len(g.incidents) > 10000 {
		clear(g.incidents)
	}
	g.incidents[inc.ID] = created.ID
	if err := g.saveTimeline(ctx, created.ID, inc.Timeline); err != nil {
		return err
	}
	g.notifyIncident(ctx, created)
	g.changed("incident", created.ID)
	return nil
}

func (g *Gateway) notifyIncident(ctx context.Context, in store.Incident) {
	g.notify(ctx, Notification{Kind: "incident", Severity: severities[in.Severity], ServerID: in.ServerID,
		IncidentID: in.ID, Title: in.Title})
}

// CloseIncident makes the next signal of the server open a new incident.
func (g *Gateway) CloseIncident(serverID, incidentID string) {
	g.detectMu.Lock()
	defer g.detectMu.Unlock()
	for corrID, id := range g.incidents {
		if id == incidentID {
			g.corr.Close(serverID, corrID)
		}
	}
	if err := g.store.DeleteSetting(context.Background(), timelineKey(incidentID)); err != nil && !errors.Is(err, store.ErrNotFound) {
		g.log.Warn("forget incident timeline", "error", err)
	}
}

// The store keeps an incident's events but not the correlator's entries, which
// hold the scores and which findings report one deed.
func timelineKey(incidentID string) string { return "internal.incident." + incidentID }

func (g *Gateway) saveTimeline(ctx context.Context, incidentID string, entries []detect.Entry) error {
	b, err := json.Marshal(entries)
	if err == nil {
		err = g.store.SetSetting(ctx, timelineKey(incidentID), b)
	}
	if err != nil {
		return fmt.Errorf("store incident timeline: %w", err)
	}
	return nil
}

var containerID = regexp.MustCompile(`^[a-f0-9]{12,64}$`)

// Workload names what an event is about, when it can be frozen.
func Workload(attrs map[string]string) *wardenv1.WorkloadRef {
	if id := attrs[core.AttrContainerID]; containerID.MatchString(id) {
		return &wardenv1.WorkloadRef{Target: &wardenv1.WorkloadRef_ContainerId{ContainerId: id}}
	}
	pid, err1 := strconv.ParseUint(attrs[core.AttrPID], 10, 32)
	ticks, err2 := strconv.ParseUint(attrs[core.AttrStartTicks], 10, 64)
	if err1 != nil || err2 != nil || pid < 2 {
		return nil
	}
	return &wardenv1.WorkloadRef{Target: &wardenv1.WorkloadRef_Process{
		Process: &wardenv1.ProcessRef{Pid: uint32(pid), StartTimeTicks: ticks}}}
}

// autoFreeze runs under detectMu.
func (g *Gateway) autoFreeze(ctx context.Context, serverID string, e *wardenv1.Event) {
	on, err := g.store.Setting(ctx, SettingAutoFreeze)
	w := Workload(e.GetAttributes())
	if err != nil || string(on) != "true" || w == nil || g.freezeHeld(ctx, serverID) {
		return
	}
	g.frozen[serverID] = recent(g.frozen[serverID], g.now(), time.Hour)
	if len(g.frozen[serverID]) >= freezesPerHour {
		return
	}
	g.frozen[serverID] = append(g.frozen[serverID], g.now())
	if _, err := g.Dispatch(ctx, "", serverID, "automatic freeze", func(c *wardenv1.Command) {
		c.Body = &wardenv1.Command_FreezeWorkload{FreezeWorkload: &wardenv1.FreezeWorkload{Workload: w}}
	}); err != nil {
		g.log.Error("freeze workload", "server_id", serverID, "error", err)
		return
	}
	g.audit(ctx, "workload.freeze", serverID, "automatic")
}

func (g *Gateway) metricAlert(ctx context.Context, a detect.Alert) {
	if a.Kind == detect.AlertOffline {
		status := store.ServerOnline
		if a.Firing {
			status = store.ServerOffline
		}
		if err := g.store.SetServerStatus(ctx, a.ServerID, status); err != nil && !errors.Is(err, store.ErrNotFound) {
			g.log.Error("set server status", "server_id", a.ServerID, "error", err)
		}
		g.changed("server", a.ServerID)
	}
	if a.Firing {
		g.notify(ctx, Notification{Kind: "metric", Severity: a.Severity, ServerID: a.ServerID, Subject: a.ID, Title: a.Title})
	}
}

// thresholds reads a server's alert thresholds, at the moment so that a change
// needs no restart. What cannot be read leaves the default.
func (g *Gateway) thresholds(ctx context.Context, serverID string) detect.Thresholds {
	read := func(key string) []byte {
		b, err := g.store.Setting(ctx, key)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			g.log.Error("read threshold", "key", key, "error", err)
		}
		return b
	}
	number := func(key string) int {
		n, _ := strconv.Atoi(string(read(key)))
		return n
	}
	base := detect.Thresholds{Disk: number(detect.SettingDiskPercent), Memory: number(detect.SettingMemoryPercent),
		Inode: number(detect.SettingInodePercent)}
	list, err := detect.ParseOverrides(string(read(detect.SettingOverrides)))
	if err != nil {
		g.log.Error("read threshold overrides", "error", err)
	}
	var groups []string
	if len(list) > 0 {
		v, err := g.store.Server(ctx, serverID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			g.log.Error("read server groups", "server_id", serverID, "error", err)
		}
		groups = v.GroupIDs
	}
	return detect.Resolve(base, list, serverID, groups)
}

// Forget drops what is remembered about a deleted server.
func (g *Gateway) Forget(serverID string) {
	g.Disconnect(serverID)
	g.monitor.Forget(serverID)
	g.forgetIdentity(context.Background(), serverID)
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.limits, serverID)
	delete(g.peers, serverID)
	delete(g.terms, serverID)
}

// restore reloads open incidents and two weeks of metrics after a restart.
func (g *Gateway) restore(ctx context.Context) error {
	var open []store.Incident
	cursor := ""
	for range 20 {
		page, err := g.store.Incidents(ctx, store.IncidentFilter{Statuses: []string{store.IncidentOpen}},
			store.PageRequest{Limit: store.MaxLimit, Cursor: cursor})
		if err != nil {
			return err
		}
		open = append(open, page.Items...)
		if cursor = page.NextCursor; cursor == "" {
			break
		}
	}
	// Newest first, so the oldest is restored first and the newest wins.
	for _, in := range slices.Backward(open) {
		g.incidents[in.ID] = in.ID
		entries := []detect.Entry{{At: in.OpenedAt, LastAt: in.UpdatedAt, RuleID: "restored",
			Severity: severities[in.Severity], Score: in.Score, Title: in.Title, Count: 1}}
		if b, err := g.store.Setting(ctx, timelineKey(in.ID)); err == nil {
			var saved []detect.Entry
			if json.Unmarshal(b, &saved) == nil && len(saved) > 0 {
				entries = saved
			}
		}
		g.corr.Restore(detect.Incident{
			ID: in.ID, ServerID: in.ServerID, Title: in.Title, Severity: in.Severity, Score: in.Score,
			OpenedAt: entries[0].At, UpdatedAt: in.UpdatedAt,
			Timeline: entries,
		})
	}
	servers, err := g.store.Servers(ctx)
	if err != nil {
		return err
	}
	now := g.now()
	for _, s := range servers {
		if s.Status == store.ServerOnline || s.Status == store.ServerIsolated {
			g.monitor.Expect(s.ID)
		}
		series, err := g.store.QueryMetrics(ctx, s.ID, now.Add(-14*24*time.Hour), now)
		if err != nil {
			return err
		}
		for name, values := range map[string][]float64{"cpu": series.CPU, "memory": series.Memory,
			"net_rx": series.NetRx, "net_tx": series.NetTx} {
			for i, v := range values {
				g.monitor.Seed(s.ID, name, series.At[i], v)
			}
		}
	}
	return nil
}
