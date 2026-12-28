package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"
)

// Server states.
const (
	ServerPending  = "pending"
	ServerOnline   = "online"
	ServerOffline  = "offline"
	ServerIsolated = "isolated"
)

// Address kinds.
const (
	AddressPublic  = "public"
	AddressPrivate = "private"
	AddressEgress  = "egress"
)

const maxServers = 1000

// Server is a managed machine. Usage percentages are not kept here; see
// LatestMetrics.
type Server struct {
	ID             string
	Name           string
	Status         string
	GroupIDs       []string
	PublicIPs      []string
	PrivateIPs     []string
	EgressIPs      []string
	MeshIP         string
	PrivateNetwork string
	OS             string
	AgentVersion   string
	SSHPort        uint16
	FirewallMode   string // "observe" or "enforce"
	IsRelay        bool
	IsController   bool
	TrapsEnabled   bool
	SafeMode       bool
	Host           json.RawMessage // as last reported; written by the server
	CreatedAt      time.Time
	LastSeenAt     time.Time
}

// ServerEdit holds the changes a person makes; nil fields are left alone.
type ServerEdit struct {
	Name           *string
	GroupIDs       *[]string
	PrivateNetwork *string
	IsController   *bool
}

// ServerReport is what an agent says about its machine.
type ServerReport struct {
	OS           string
	AgentVersion string
	SSHPort      uint16
	SafeMode     bool
	Host         json.RawMessage
}

// Group is a named set of servers.
type Group struct {
	ID        string
	Name      string
	ServerIDs []string
}

// CreateServer adds a server waiting for enrollment.
func (s *Store) CreateServer(ctx context.Context, name string, groupIDs []string) (Server, error) {
	if name == "" || len(name) > 100 {
		return Server{}, fmt.Errorf("create server: name: %w", ErrInvalid)
	}
	srv := Server{ID: NewID(), Name: name, Status: ServerPending, GroupIDs: groupIDs, SSHPort: 22,
		FirewallMode: "observe", CreatedAt: fromMS(ms(s.now()))}
	err := inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO servers (id, name, status, created_at) VALUES (?, ?, ?, ?)`,
			srv.ID, srv.Name, srv.Status, ms(srv.CreatedAt)); err != nil {
			return err
		}
		return setServerGroups(ctx, tx, srv.ID, groupIDs)
	})
	return srv, wrap("create server", err)
}

func setServerGroups(ctx context.Context, tx *sql.Tx, serverID string, groupIDs []string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM server_groups WHERE server_id = ?`, serverID); err != nil {
		return err
	}
	for _, g := range groupIDs {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO server_groups (server_id, group_id) VALUES (?, ?)`, serverID, g); err != nil {
			return err
		}
	}
	return nil
}

const serverColumns = `SELECT s.id, s.name, s.status, s.mesh_ip, s.private_network, s.os, s.agent_version, s.ssh_port,
	s.firewall_mode, COALESCE(r.enabled, 0), s.is_coolify, s.traps_enabled, s.safe_mode, s.host, s.created_at, s.last_seen_at
	FROM servers s LEFT JOIN relays r ON r.server_id = s.id`

func scanServer(r scanner) (Server, error) {
	var v Server
	var host string
	var created, seen int64
	err := r.Scan(&v.ID, &v.Name, &v.Status, &v.MeshIP, &v.PrivateNetwork, &v.OS, &v.AgentVersion, &v.SSHPort,
		&v.FirewallMode, &v.IsRelay, &v.IsController, &v.TrapsEnabled, &v.SafeMode, &host, &created, &seen)
	if host != "" {
		v.Host = json.RawMessage(host)
	}
	v.CreatedAt, v.LastSeenAt = fromMS(created), fromMS(seen)
	return v, err
}

// Server returns one server.
func (s *Store) Server(ctx context.Context, id string) (Server, error) {
	out, err := s.servers(ctx, id)
	if err == nil && len(out) == 0 {
		err = ErrNotFound
	}
	if err != nil {
		return Server{}, wrap("get server", err)
	}
	return out[0], nil
}

// Servers returns the whole fleet, ordered by name.
func (s *Store) Servers(ctx context.Context) ([]Server, error) {
	out, err := s.servers(ctx, "")
	return out, wrap("list servers", err)
}

func (s *Store) servers(ctx context.Context, id string) ([]Server, error) {
	var w where
	if id != "" {
		w.add("s.id = ?", id)
	}
	out, err := collect(ctx, s.core.r, scanServer, serverColumns+w.String()+" ORDER BY s.name LIMIT ?", append(w.args, maxServers)...)
	if err != nil || len(out) == 0 {
		return out, err
	}
	index := make(map[string]*Server, len(out))
	for i := range out {
		index[out[i].ID] = &out[i]
	}
	var wm where
	if id != "" {
		wm.add("server_id = ?", id)
	}
	type row struct{ server, kind, value string }
	scan := func(r scanner) (v row, err error) { return v, r.Scan(&v.server, &v.kind, &v.value) }
	rows, err := collect(ctx, s.core.r, scan,
		`SELECT server_id, 'group', group_id FROM server_groups`+wm.String()+
			` UNION ALL SELECT server_id, kind, ip FROM server_addresses`+wm.String()+` ORDER BY 1, 2, 3`,
		append(append([]any{}, wm.args...), wm.args...)...)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		v := index[r.server]
		if v == nil {
			continue
		}
		switch r.kind {
		case "group":
			v.GroupIDs = append(v.GroupIDs, r.value)
		case AddressPublic:
			v.PublicIPs = append(v.PublicIPs, r.value)
		case AddressPrivate:
			v.PrivateIPs = append(v.PrivateIPs, r.value)
		case AddressEgress:
			v.EgressIPs = append(v.EgressIPs, r.value)
		}
	}
	return out, nil
}

// UpdateServer applies a person's edit.
func (s *Store) UpdateServer(ctx context.Context, id string, e ServerEdit) error {
	if e.Name != nil && (*e.Name == "" || len(*e.Name) > 100) {
		return fmt.Errorf("update server: name: %w", ErrInvalid)
	}
	return wrap("update server", inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(ctx, `UPDATE servers SET name = COALESCE(?, name),
			private_network = COALESCE(?, private_network), is_coolify = COALESCE(?, is_coolify) WHERE id = ?`,
			e.Name, e.PrivateNetwork, e.IsController, id)); err != nil {
			return err
		}
		if e.GroupIDs == nil {
			return nil
		}
		return setServerGroups(ctx, tx, id, *e.GroupIDs)
	}))
}

// ReportServer records what the agent said when it connected.
func (s *Store) ReportServer(ctx context.Context, id string, r ServerReport) error {
	if len(r.Host) > 64<<10 {
		return fmt.Errorf("report server: host too large: %w", ErrInvalid)
	}
	return s.execOne(ctx, "report server", `UPDATE servers SET os = ?, agent_version = ?, ssh_port = ?, safe_mode = ?, host = ? WHERE id = ?`,
		clip(r.OS, 200), clip(r.AgentVersion, 64), r.SSHPort, r.SafeMode, string(r.Host), id)
}

// SetServerStatus sets pending, online or offline. An isolated server stays
// isolated until ReleaseIsolation; asking to change it is not an error.
func (s *Store) SetServerStatus(ctx context.Context, id, status string) error {
	if status == ServerIsolated {
		return fmt.Errorf("set server status: use StartIsolation: %w", ErrInvalid)
	}
	return s.execOne(ctx, "set server status",
		`UPDATE servers SET status = CASE status WHEN 'isolated' THEN status ELSE ? END WHERE id = ?`, status, id)
}

// TouchServer records contact with a server. To spare replication it writes at
// most once every 30 seconds, so LastSeenAt may lag by that much.
func (s *Store) TouchServer(ctx context.Context, id string, at time.Time) error {
	_, err := s.core.w.ExecContext(ctx, `UPDATE servers SET last_seen_at = ? WHERE id = ? AND last_seen_at <= ?`,
		ms(at), id, ms(at)-30_000)
	return wrap("touch server", err)
}

// SetFirewallMode records whether the server observes or enforces.
func (s *Store) SetFirewallMode(ctx context.Context, id, mode string) error {
	return s.execOne(ctx, "set firewall mode", `UPDATE servers SET firewall_mode = ? WHERE id = ?`, mode, id)
}

// SetAddresses records the addresses of one kind a server currently has.
// Addresses no longer present are removed; changed reports whether the set
// differs from before.
func (s *Store) SetAddresses(ctx context.Context, serverID, kind string, ips []string) (changed bool, err error) {
	if len(ips) > 64 {
		return false, fmt.Errorf("set addresses: too many: %w", ErrInvalid)
	}
	want := make(map[string]bool, len(ips))
	for _, ip := range ips {
		a, err := netip.ParseAddr(ip)
		if err != nil {
			return false, fmt.Errorf("set addresses: %w", ErrInvalid)
		}
		want[a.String()] = true
	}
	canonical := slices.Sorted(maps.Keys(want))
	err = inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		old, err := collect(ctx, tx, scanString, `SELECT ip FROM server_addresses WHERE server_id = ? AND kind = ?`, serverID, kind)
		if err != nil {
			return err
		}
		changed = len(old) != len(want)
		for _, ip := range old {
			changed = changed || !want[ip]
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM server_addresses WHERE server_id = ? AND kind = ?
			AND ip NOT IN (SELECT value FROM json_each(?))`, serverID, kind, jsonText(canonical)); err != nil {
			return err
		}
		now := ms(s.now())
		for _, ip := range canonical {
			if _, err := tx.ExecContext(ctx, `INSERT INTO server_addresses (server_id, kind, ip, first_seen, last_seen)
				VALUES (?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET last_seen = excluded.last_seen`,
				serverID, kind, ip, now, now); err != nil {
				return err
			}
		}
		return nil
	})
	return changed, wrap("set addresses", err)
}

// DeleteServer removes a server and what only concerns it. Events, incidents,
// audit entries and command sequence numbers remain.
func (s *Store) DeleteServer(ctx context.Context, id string) error {
	if err := s.execOne(ctx, "delete server", `DELETE FROM servers WHERE id = ?`, id); err != nil {
		return err
	}
	for _, q := range []string{
		`DELETE FROM metrics_raw WHERE server_id = ?`, `DELETE FROM metrics_1m WHERE server_id = ?`,
		`DELETE FROM metrics_15m WHERE server_id = ?`, `DELETE FROM server_state WHERE server_id = ?`,
		`DELETE FROM rollup_dirty WHERE server_id = ?`,
	} {
		if _, err := s.metrics.w.ExecContext(ctx, q, id); err != nil {
			return wrap("delete server metrics", err)
		}
	}
	return nil
}

// CreateGroup adds an empty group.
func (s *Store) CreateGroup(ctx context.Context, name string) (Group, error) {
	if name == "" || len(name) > 100 {
		return Group{}, fmt.Errorf("create group: name: %w", ErrInvalid)
	}
	g := Group{ID: NewID(), Name: name}
	_, err := s.core.w.ExecContext(ctx, `INSERT INTO groups (id, name, created_at) VALUES (?, ?, ?)`, g.ID, g.Name, ms(s.now()))
	return g, wrap("create group", err)
}

// Groups returns every group with its members, ordered by name.
func (s *Store) Groups(ctx context.Context) ([]Group, error) {
	type row struct{ id, name, server string }
	scan := func(r scanner) (v row, err error) { return v, r.Scan(&v.id, &v.name, &v.server) }
	rows, err := collect(ctx, s.core.r, scan, `SELECT g.id, g.name, COALESCE(m.server_id, '') FROM groups g
		LEFT JOIN server_groups m ON m.group_id = g.id ORDER BY g.name, m.server_id LIMIT 10000`)
	if err != nil {
		return nil, wrap("list groups", err)
	}
	var out []Group
	for _, r := range rows {
		if len(out) == 0 || out[len(out)-1].ID != r.id {
			out = append(out, Group{ID: r.id, Name: r.name})
		}
		if r.server != "" {
			g := &out[len(out)-1]
			g.ServerIDs = append(g.ServerIDs, r.server)
		}
	}
	return out, nil
}

// UpdateGroup renames a group or replaces its members; nil leaves as is.
func (s *Store) UpdateGroup(ctx context.Context, id string, name *string, serverIDs *[]string) error {
	if name != nil && (*name == "" || len(*name) > 100) {
		return fmt.Errorf("update group: name: %w", ErrInvalid)
	}
	return wrap("update group", inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(ctx, `UPDATE groups SET name = COALESCE(?, name) WHERE id = ?`, name, id)); err != nil {
			return err
		}
		if serverIDs == nil {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM server_groups WHERE group_id = ?`, id); err != nil {
			return err
		}
		for _, srv := range *serverIDs {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO server_groups (server_id, group_id) VALUES (?, ?)`, srv, id); err != nil {
				return err
			}
		}
		return nil
	}))
}

// DeleteGroup removes a group, not its servers.
func (s *Store) DeleteGroup(ctx context.Context, id string) error {
	return s.execOne(ctx, "delete group", `DELETE FROM groups WHERE id = ?`, id)
}
