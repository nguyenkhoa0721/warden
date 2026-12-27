package policy

import (
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"

	wardenv1 "warden/gen/warden/v1"
)

// MeshNetwork is where every server's WireGuard address comes from.
var MeshNetwork = netip.MustParsePrefix("10.90.0.0/16")

// CompileMesh returns the desired WireGuard state of every server. A server no
// WireGuard rule touches gets an empty address, which removes the interface.
// Public keys and relay endpoints are left for the hub to fill in by server ID.
func CompileMesh(f Fleet, rules []Rule) (map[string]*wardenv1.SyncMesh, error) {
	if err := Validate(f, rules); err != nil {
		return nil, fmt.Errorf("compile mesh: %w", err)
	}
	x := newIndex(f)
	pairs := x.meshPairs(sortedRules(rules))
	out := make(map[string]*wardenv1.SyncMesh, len(x.servers))
	port := wireGuardPort(f)
	for _, s := range x.servers {
		m := &wardenv1.SyncMesh{}
		out[s.ID] = m
		if len(pairs[s.ID]) == 0 {
			continue
		}
		// With the network's prefix, so that the agent refuses peers outside it.
		m.Address = netip.PrefixFrom(s.MeshIP, MeshNetwork.Bits()).String()
		m.ListenPort = uint32(port)
		for _, id := range slices.Sorted(maps.Keys(pairs[s.ID])) {
			peer := x.byID[id]
			m.Peers = append(m.Peers, &wardenv1.MeshPeer{
				ServerId:  id,
				AllowedIp: netip.PrefixFrom(peer.MeshIP, peer.MeshIP.BitLen()).String(),
				Endpoint:  endpoint(s, peer, port),
			})
		}
	}
	return out, nil
}

// endpoint is where from reaches peer, or "" when peer has no reachable
// address.
func endpoint(from, peer *Server, port uint16) string {
	addrs := hostPrefixes(peer.PublicIPs)
	if sharePrivateNetwork(from, peer) {
		if private := hostPrefixes(peer.PrivateIPs); len(private) > 0 {
			addrs = private
		}
	}
	if len(addrs) == 0 {
		return ""
	}
	slices.SortFunc(addrs, comparePrefix)
	return net.JoinHostPort(addrs[0].Addr().String(), strconv.Itoa(int(port)))
}
