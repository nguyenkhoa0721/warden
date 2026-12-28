package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/core"
	"warden/internal/hub/detect"
	"warden/internal/hub/store"
	"warden/internal/policy"
)

const (
	maxEventsPerBatch  = 500
	maxSamplesPerBatch = 120
	maxInterfaces      = 32
	maxAddresses       = 16
	maxContainers      = 200
	maxProcesses       = 50
	maxPorts           = 500
	maxObservations    = 2000
	maxMeshStatus      = 100
)

var kindPattern = regexp.MustCompile(`^[a-z_]{1,32}\.[a-z_]{1,32}$`)

func clip(s string, n int) string {
	s = strings.ToValidUTF8(s, "?")
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// EventID is the stored ID of an agent's event. It keeps one server's IDs from
// colliding with, and so hiding, another's.
func EventID(serverID, id string) string {
	sum := sha256.Sum256([]byte(serverID + "\x00" + id))
	return hex.EncodeToString(sum[:16])
}

func bounded(e *wardenv1.Event, id string) *wardenv1.Event {
	out := &wardenv1.Event{Id: id, At: e.GetAt(), Kind: e.GetKind(), Severity: e.GetSeverity(),
		Subject: clip(e.GetSubject(), core.MaxAttributeBytes), Attributes: map[string]string{}}
	keys := slices.Sorted(maps.Keys(e.GetAttributes()))
	for _, k := range keys[:min(len(keys), core.MaxAttributes)] {
		out.Attributes[clip(k, 64)] = clip(e.GetAttributes()[k], core.MaxAttributeBytes)
	}
	return out
}

// events stores a batch, runs detection on what is new and returns what to
// acknowledge. Resent events are recognised by their ID.
func (g *Gateway) events(ctx context.Context, serverID string, limits *serverLimits, batch *wardenv1.EventBatch) ([]string, error) {
	in := batch.GetEvents()
	in = in[:min(len(in), maxEventsPerBatch)]
	// Waiting holds back only this server's stream.
	if err := limits.events.WaitN(ctx, len(in)); err != nil {
		return nil, err
	}
	var acks []string
	var rows []store.Event
	clean := map[string]*wardenv1.Event{}
	for _, e := range in {
		if e.GetId() == "" || len(e.GetId()) > 64 {
			continue
		}
		// A malformed event is acknowledged and dropped, or it would return for ever.
		acks = append(acks, e.GetId())
		if !kindPattern.MatchString(e.GetKind()) {
			continue
		}
		id := EventID(serverID, e.GetId())
		c := bounded(e, id)
		clean[id] = c
		var at time.Time
		if c.GetAt().IsValid() {
			at = c.GetAt().AsTime()
		}
		heading := title(c.Kind)
		if c.Kind == core.EventNote && c.Attributes["action"] == "freeze_expired" {
			heading = "Auto-freeze expired, workload is running again"
		}
		rows = append(rows, store.Event{ID: id, At: at, ServerID: serverID, Kind: c.Kind,
			Severity: c.Severity, Title: heading, Subject: c.Subject, Attributes: c.Attributes})
	}
	g.detectMu.Lock()
	defer g.detectMu.Unlock()
	rows = g.withinDay(ctx, serverID, rows)
	fresh, err := g.store.InsertEvents(ctx, rows)
	if err != nil {
		return nil, err
	}
	for _, id := range fresh {
		g.detect(ctx, serverID, clean[id])
	}
	return acks, nil
}

var titles = map[string]string{
	core.EventLoginSucceeded: "Successful login", core.EventLoginFailed: "Failed login",
	core.EventLoginEnded: "Login session ended", core.EventSudo: "Used sudo",
	core.EventFileChanged: "File changed", core.EventFileCreated: "New file", core.EventFileDeleted: "File deleted",
	core.EventJobAdded: "New job", core.EventJobChanged: "Job changed", core.EventTrapTouched: "Trap touched",
	core.EventContainerStarted: "Container started", core.EventContainerStopped: "Container stopped",
}

func title(kind string) string {
	if t, ok := titles[kind]; ok {
		return t
	}
	return kind
}

// ModuleState is an agent module as last reported.
type ModuleState struct {
	Name    string `json:"name"`
	Healthy bool   `json:"healthy"`
	Detail  string `json:"detail"`
}

func (g *Gateway) heartbeat(ctx context.Context, serverID string, h *wardenv1.Heartbeat) {
	for _, a := range g.monitor.Heartbeat(serverID) {
		g.metricAlert(ctx, a)
	}
	if err := g.store.SetServerStatus(ctx, serverID, store.ServerOnline); err != nil {
		g.writeError("mark server online", "server_id", serverID, "error", err)
	}
	if err := g.store.TouchServer(ctx, serverID, g.now()); err != nil {
		g.writeError("touch server", "server_id", serverID, "error", err)
	}
	var mods []ModuleState
	for _, m := range h.GetModules()[:min(len(h.GetModules()), 32)] {
		mods = append(mods, ModuleState{clip(m.GetName(), 64), m.GetHealthy(), clip(m.GetDetail(), 256)})
	}
	if len(mods) > 0 {
		g.saveState(ctx, serverID, "modules", mods)
	}
}

// StateAgentTerm is the server state holding the leadership term its agent
// last accepted. One below the hub's means the agent ignores this hub.
const StateAgentTerm = store.StateAgentTerm

// writeError logs a failure that every message of every agent would repeat, at
// most once a minute for each kind.
func (g *Gateway) writeError(msg string, args ...any) {
	now := g.now()
	g.mu.Lock()
	last, seen := g.logged[msg]
	quiet := seen && now.Sub(last) < time.Minute
	if !quiet {
		g.logged[msg] = now
	}
	g.mu.Unlock()
	if !quiet {
		g.log.Error(msg, args...)
	}
}

func (g *Gateway) saveState(ctx context.Context, serverID, kind string, v any) {
	b, err := json.Marshal(v)
	if err == nil {
		err = g.store.SetServerState(ctx, serverID, kind, b)
	}
	if err != nil {
		g.writeError("store server state", "server_id", serverID, "kind", kind, "error", err)
	}
}

func (g *Gateway) hello(ctx context.Context, serverID string, remote netip.Addr, h *wardenv1.Hello) {
	g.hostInfo(ctx, serverID, h.GetAgentVersion(), h.GetHost())
	if s, err := g.store.Server(ctx, serverID); err == nil && s.SafeMode != h.GetSafeMode() {
		if err := g.store.ReportServer(ctx, serverID, store.ServerReport{OS: s.OS, AgentVersion: s.AgentVersion,
			SSHPort: s.SSHPort, SafeMode: h.GetSafeMode(), Host: s.Host}); err != nil {
			g.writeError("record safe mode", "server_id", serverID, "error", err)
		}
	}
	g.saveState(ctx, serverID, StateAgentTerm, h.GetTerm())
	g.seenFrom(ctx, serverID, remote)
	g.heartbeat(ctx, serverID, &wardenv1.Heartbeat{})
	g.higherTerm(ctx, serverID, h.GetTerm())
	g.changed("server", serverID)
}

func (g *Gateway) hostInfo(ctx context.Context, serverID, version string, h *wardenv1.HostInfo) {
	if h == nil {
		return
	}
	old, err := g.store.Server(ctx, serverID)
	if err != nil {
		g.writeError("read server", "server_id", serverID, "error", err)
		return
	}
	if version == "" {
		version = old.AgentVersion
	}
	raw, err := json.Marshal(h)
	if err != nil || len(raw) > 32<<10 {
		raw = old.Host
	}
	port := h.GetSshPort()
	if port == 0 || port > 65535 {
		port = uint32(old.SSHPort)
	}
	if err := g.store.ReportServer(ctx, serverID, store.ServerReport{
		OS: clip(h.GetOsId()+" "+h.GetOsVersion(), 100), AgentVersion: clip(version, 64), SSHPort: uint16(port),
		SafeMode: old.SafeMode, Host: raw,
	}); err != nil {
		g.writeError("record server report", "server_id", serverID, "error", err)
	}
	var public, private []string
	for _, i := range h.GetInterfaces()[:min(len(h.GetInterfaces()), maxInterfaces)] {
		for _, c := range i.GetCidrs()[:min(len(i.GetCidrs()), maxAddresses)] {
			// The interface's own address, never its subnet.
			p, err := netip.ParsePrefix(c)
			if err != nil || !p.Addr().IsGlobalUnicast() {
				continue
			}
			switch i.GetKind() {
			case wardenv1.NetworkInterface_KIND_PUBLIC:
				public = append(public, p.Addr().String())
			case wardenv1.NetworkInterface_KIND_PRIVATE:
				private = append(private, p.Addr().String())
			}
		}
	}
	public, private = public[:min(len(public), maxAddresses)], private[:min(len(private), maxAddresses)]
	public, private = g.claimed(ctx, serverID, public, false), g.claimed(ctx, serverID, private, true)
	g.setAddresses(ctx, serverID, store.AddressPublic, public)
	g.keepHostKeys(ctx, serverID, old.Name, h.GetSshHostKeys())
	g.setAddresses(ctx, serverID, store.AddressPrivate, private)
	if h.GetWireguardPublicKey() != "" {
		g.meshPeer(ctx, serverID, old.Name, h.GetWireguardPublicKey())
	}
}

func (g *Gateway) setAddresses(ctx context.Context, serverID, kind string, ips []string) {
	old, err := g.store.Server(ctx, serverID)
	if err != nil {
		return
	}
	had := map[string]int{store.AddressPublic: len(old.PublicIPs), store.AddressPrivate: len(old.PrivateIPs),
		store.AddressEgress: len(old.EgressIPs)}[kind]
	changed, err := g.store.SetAddresses(ctx, serverID, kind, ips)
	if err != nil {
		g.writeError("record addresses", "server_id", serverID, "error", err)
		return
	}
	// Rules are never changed on their own: a person approves every change.
	if changed && had > 0 {
		g.notify(ctx, Notification{Kind: "address_changed", Severity: wardenv1.Severity_SEVERITY_HIGH, ServerID: serverID,
			Title: "The IP address of server " + old.Name + " has changed, review the firewall rules"})
	}
}

// meshPeer records the server's WireGuard key and gives it a mesh address.
func (g *Gateway) meshPeer(ctx context.Context, serverID, name, key string) {
	if raw, err := base64.StdEncoding.DecodeString(key); err != nil || len(raw) != 32 {
		return
	}
	g.queueMu.Lock()
	defer g.queueMu.Unlock()
	peers, err := g.store.MeshPeers(ctx)
	if err != nil {
		g.writeError("list mesh peers", "error", err)
		return
	}
	used := map[string]bool{}
	ip := ""
	for _, p := range peers {
		used[p.MeshIP] = true
		if p.ServerID == serverID {
			ip = p.MeshIP
			if p.PublicKey != key {
				g.notify(ctx, Notification{Kind: "wireguard_key_changed", Severity: wardenv1.Severity_SEVERITY_HIGH, ServerID: serverID,
					Title: "The WireGuard key of server " + name + " has changed"})
			}
		}
	}
	for a := policy.MeshNetwork.Addr().Next(); ip == "" && policy.MeshNetwork.Contains(a.Next()); a = a.Next() {
		if !used[a.String()] {
			ip = a.String()
		}
	}
	if err := g.store.SetMeshPeer(ctx, store.MeshPeer{ServerID: serverID, PublicKey: key, MeshIP: ip}); err != nil {
		g.writeError("record mesh peer", "server_id", serverID, "error", err)
	}
}

func (g *Gateway) metrics(ctx context.Context, serverID string, limits *serverLimits, batch *wardenv1.MetricsBatch) {
	in := batch.GetSamples()
	in = in[:min(len(in), maxSamplesPerBatch)]
	if len(in) == 0 || !limits.metrics.AllowN(time.Now(), len(in)) {
		return
	}
	var rows []store.Sample
	limit := g.thresholds(ctx, serverID)
	for _, s := range in {
		if !s.GetAt().IsValid() {
			continue
		}
		at := s.GetAt().AsTime().Truncate(time.Second)
		row := store.Sample{ServerID: serverID, At: at, CPU: float64(s.GetCpuPercent()), Steal: float64(s.GetCpuStealPercent()),
			Load1: float64(s.GetLoad1()), MemoryUsed: float64(s.GetMemoryUsedBytes()), MemoryTotal: float64(s.GetMemoryTotalBytes()),
			SwapUsed: float64(s.GetSwapUsedBytes()), DiskRead: float64(s.GetDiskReadBytesPerSecond()),
			DiskWrite: float64(s.GetDiskWriteBytesPerSecond()), NetRx: float64(s.GetNetRxBytesPerSecond()),
			NetTx: float64(s.GetNetTxBytesPerSecond())}
		sample := detect.Sample{At: at, CPUPercent: row.CPU, NetRxBytesPerSecond: row.NetRx, NetTxBytes: row.NetTx,
			Limits: limit}
		if row.MemoryTotal > 0 {
			sample.MemoryPercent = 100 * row.MemoryUsed / row.MemoryTotal
		}
		for _, d := range s.GetDisks()[:min(len(s.GetDisks()), 32)] {
			if d.GetTotalBytes() == 0 {
				continue
			}
			used := 100 * float64(d.GetUsedBytes()) / float64(d.GetTotalBytes())
			row.Disk, row.Inodes = max(row.Disk, used), max(row.Inodes, float64(d.GetInodesUsedPercent()))
			sample.Disks = append(sample.Disks, detect.Disk{Mount: clip(d.GetMount(), 200), UsedPercent: used,
				InodesPercent: float64(d.GetInodesUsedPercent())})
		}
		rows = append(rows, row)
		for _, a := range g.monitor.Observe(serverID, sample) {
			g.metricAlert(ctx, a)
		}
	}
	if _, err := g.store.InsertMetrics(ctx, rows); err != nil {
		g.writeError("store metrics", "server_id", serverID, "error", err)
		return
	}
	last := in[len(in)-1]
	containers := last.GetContainers()[:min(len(last.GetContainers()), maxContainers)]
	for _, c := range containers {
		c.Id, c.Name, c.Image, c.State = clip(c.Id, 80), clip(c.Name, 200), clip(c.Image, 300), clip(c.State, 40)
	}
	processes := last.GetTopProcesses()[:min(len(last.GetTopProcesses()), maxProcesses)]
	for _, p := range processes {
		p.Name, p.User, p.Command = clip(p.Name, 100), clip(p.User, 64), clip(p.Command, 256)
	}
	g.saveState(ctx, serverID, "containers", containers)
	g.saveState(ctx, serverID, "processes", processes)
}

func (g *Gateway) state(ctx context.Context, serverID string, r *wardenv1.StateReport) {
	if fw := r.GetFirewall(); fw != nil {
		raw, err := proto.Marshal(fw)
		if err == nil && len(raw) <= 256<<10 {
			var conflicts []string
			if s, err := g.store.Server(ctx, serverID); err == nil {
				host := new(wardenv1.HostInfo)
				if json.Unmarshal(s.Host, host) == nil {
					conflicts = host.GetConflictingFirewalls()
				}
			}
			if err := g.store.SetServerFirewall(ctx, store.ServerFirewall{
				ServerID: serverID, Revision: fw.GetRevision(), InSync: !r.GetFirewallPendingConfirmation(),
				Pending: r.GetFirewallPendingConfirmation(), Conflicts: conflicts, Spec: raw,
			}); err != nil {
				g.writeError("store firewall state", "server_id", serverID, "error", err)
			}
		}
	}
	var ports []Port
	for _, p := range r.GetListeningPorts()[:min(len(r.GetListeningPorts()), maxPorts)] {
		if p.GetPort() == 0 || p.GetPort() > 65535 {
			continue
		}
		ports = append(ports, Port{protocolName(p.GetProtocol()), p.GetPort(), clip(p.GetAddress(), 64),
			clip(p.GetProcess(), 100), clip(p.GetContainer(), 200)})
	}
	g.saveState(ctx, serverID, "ports", ports)
	g.saveState(ctx, serverID, "isolated", r.GetIsolated())
	g.saveState(ctx, serverID, "bans_enforced", r.GetBansEnforced())
	for _, m := range r.GetMeshPeers()[:min(len(r.GetMeshPeers()), maxMeshStatus)] {
		if _, err := g.store.Server(ctx, m.GetServerId()); err != nil || m.GetServerId() == serverID {
			continue
		}
		var shake time.Time
		if m.GetLastHandshake().IsValid() {
			shake = m.GetLastHandshake().AsTime()
		}
		status := "down"
		if g.now().Sub(shake) < 3*time.Minute {
			status = "up"
		}
		if err := g.store.SetMeshLinkStatus(ctx, store.MeshLink{
			ServerA: serverID, ServerB: m.GetServerId(), ActivePath: clip(m.GetActivePath(), 64),
			LatencyMS: float64(m.GetLatency().AsDuration()) / float64(time.Millisecond), Status: status, LastHandshake: shake,
		}); err != nil {
			g.writeError("store mesh status", "server_id", serverID, "error", err)
		}
	}
	g.report(ctx, "", serverID)
}

func protocolName(p wardenv1.Protocol) string {
	if p == wardenv1.Protocol_PROTOCOL_UDP {
		return "udp"
	}
	return "tcp"
}

// traffic adds a report. Its connection counts are new since the last one.
// Blocked ones are kept too, marked, so that they are shown and never taken as
// proof that something needs to be allowed.
func (g *Gateway) traffic(ctx context.Context, serverID string, r *wardenv1.TrafficReport) {
	var keep []store.Traffic
	for _, o := range r.GetObservations()[:min(len(r.GetObservations()), maxObservations)] {
		src, err := netip.ParseAddr(o.GetSourceIp())
		if err != nil || src.Zone() != "" || o.GetPort() == 0 || o.GetPort() > 65535 || o.GetConnections() == 0 {
			continue
		}
		src = src.Unmap()
		last := g.now()
		if t := o.GetLastSeen().AsTime(); o.GetLastSeen().IsValid() && t.Before(last) {
			last = t
		}
		first := last
		if t := o.GetFirstSeen().AsTime(); o.GetFirstSeen().IsValid() && t.Before(first) {
			first = t
		}
		count := min(o.GetConnections(), 1<<32)
		t := store.Traffic{ServerID: serverID, SourceIP: src.String(), Protocol: protocolName(o.GetProtocol()),
			Port: uint16(o.GetPort()), Path: "ip", Blocked: o.GetBlocked(), Connections: count, FirstSeen: first, LastSeen: last}
		if o.GetPath() == wardenv1.PathKind_PATH_KIND_WIREGUARD {
			t.Path = "wireguard"
		}
		keep = append(keep, t)
	}
	if err := g.store.AddTraffic(ctx, serverID, keep); err != nil {
		g.writeError("store traffic", "server_id", serverID, "error", err)
	}
}
