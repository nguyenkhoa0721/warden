package store

import (
	"context"
	"fmt"
	"time"
)

// MeshPeer is a server's WireGuard identity.
type MeshPeer struct {
	ServerID  string
	PublicKey string
	MeshIP    string
	Endpoint  string
}

// MeshLink is the route between a pair of servers. ServerA sorts before
// ServerB.
type MeshLink struct {
	ServerA       string
	ServerB       string
	Route         string // "auto", "direct" or "relays"
	RelayIDs      []string
	ActivePath    string // "direct" or a relay's server ID
	LatencyMS     float64
	Status        string
	LastHandshake time.Time
}

// Relay is a server that forwards WireGuard packets for pairs.
type Relay struct {
	ServerID string
	Enabled  bool
	Priority int
	MaxMbps  int
	LoadMbps float64
}

// SetMeshPeer records a peer and the server's mesh address. A duplicate key or
// address is ErrConflict.
func (s *Store) SetMeshPeer(ctx context.Context, p MeshPeer) error {
	if p.PublicKey == "" || p.MeshIP == "" {
		return fmt.Errorf("set mesh peer: %w", ErrInvalid)
	}
	_, err := s.core.w.ExecContext(ctx, `INSERT INTO mesh_peers (server_id, public_key, mesh_ip, endpoint, updated_at)
		VALUES (?, ?, ?, ?, ?) ON CONFLICT (server_id) DO UPDATE SET public_key = excluded.public_key, mesh_ip = excluded.mesh_ip,
		endpoint = excluded.endpoint, updated_at = excluded.updated_at`, p.ServerID, p.PublicKey, p.MeshIP, p.Endpoint, ms(s.now()))
	if err == nil {
		_, err = s.core.w.ExecContext(ctx, `UPDATE servers SET mesh_ip = ? WHERE id = ?`, p.MeshIP, p.ServerID)
	}
	return wrap("set mesh peer", err)
}

// DeleteMeshPeer removes a server from the mesh.
func (s *Store) DeleteMeshPeer(ctx context.Context, serverID string) error {
	if _, err := s.core.w.ExecContext(ctx, `UPDATE servers SET mesh_ip = '' WHERE id = ?`, serverID); err != nil {
		return wrap("delete mesh peer", err)
	}
	return s.execOne(ctx, "delete mesh peer", `DELETE FROM mesh_peers WHERE server_id = ?`, serverID)
}

// MeshPeers returns all peers.
func (s *Store) MeshPeers(ctx context.Context) ([]MeshPeer, error) {
	out, err := collect(ctx, s.core.r, func(r scanner) (p MeshPeer, err error) {
		return p, r.Scan(&p.ServerID, &p.PublicKey, &p.MeshIP, &p.Endpoint)
	}, `SELECT server_id, public_key, mesh_ip, endpoint FROM mesh_peers ORDER BY server_id LIMIT ?`, maxServers)
	return out, wrap("list mesh peers", err)
}

func pair(a, b string) (string, string) {
	if a > b {
		return b, a
	}
	return a, b
}

// SetMeshRoute stores the route a person chose for a pair, in either order.
func (s *Store) SetMeshRoute(ctx context.Context, a, b, route string, relayIDs []string) error {
	a, b = pair(a, b)
	_, err := s.core.w.ExecContext(ctx, `INSERT INTO mesh_links (server_a, server_b, route, relay_ids, updated_at)
		VALUES (?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET route = excluded.route, relay_ids = excluded.relay_ids,
		updated_at = excluded.updated_at`, a, b, route, jsonText(relayIDs), ms(s.now()))
	return wrap("set mesh route", err)
}

// SetMeshLinkStatus records what agents measured for a pair.
func (s *Store) SetMeshLinkStatus(ctx context.Context, l MeshLink) error {
	a, b := pair(l.ServerA, l.ServerB)
	_, err := s.core.w.ExecContext(ctx, `INSERT INTO mesh_links (server_a, server_b, active_path, latency_ms, status, last_handshake, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET active_path = excluded.active_path, latency_ms = excluded.latency_ms,
		status = excluded.status, last_handshake = excluded.last_handshake, updated_at = excluded.updated_at`,
		a, b, l.ActivePath, l.LatencyMS, l.Status, ms(l.LastHandshake), ms(s.now()))
	return wrap("set mesh link status", err)
}

// MeshLinks returns every pair with a route or status.
func (s *Store) MeshLinks(ctx context.Context) ([]MeshLink, error) {
	out, err := collect(ctx, s.core.r, func(r scanner) (MeshLink, error) {
		var l MeshLink
		var relays string
		var hs int64
		if err := r.Scan(&l.ServerA, &l.ServerB, &l.Route, &relays, &l.ActivePath, &l.LatencyMS, &l.Status, &hs); err != nil {
			return l, err
		}
		l.LastHandshake = fromMS(hs)
		return l, fromJSON(relays, &l.RelayIDs)
	}, `SELECT server_a, server_b, route, relay_ids, active_path, latency_ms, status, last_handshake FROM mesh_links
		ORDER BY server_a, server_b LIMIT 100000`)
	return out, wrap("list mesh links", err)
}

// SetRelay stores a server's relay settings.
func (s *Store) SetRelay(ctx context.Context, r Relay) error {
	_, err := s.core.w.ExecContext(ctx, `INSERT INTO relays (server_id, enabled, priority, max_mbps, load_mbps, updated_at)
		VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET enabled = excluded.enabled, priority = excluded.priority,
		max_mbps = excluded.max_mbps, load_mbps = excluded.load_mbps, updated_at = excluded.updated_at`,
		r.ServerID, r.Enabled, r.Priority, r.MaxMbps, r.LoadMbps, ms(s.now()))
	return wrap("set relay", err)
}

// Relays returns relay settings in priority order.
func (s *Store) Relays(ctx context.Context) ([]Relay, error) {
	out, err := collect(ctx, s.core.r, func(r scanner) (v Relay, err error) {
		return v, r.Scan(&v.ServerID, &v.Enabled, &v.Priority, &v.MaxMbps, &v.LoadMbps)
	}, `SELECT server_id, enabled, priority, max_mbps, load_mbps FROM relays ORDER BY priority, server_id LIMIT ?`, maxServers)
	return out, wrap("list relays", err)
}
