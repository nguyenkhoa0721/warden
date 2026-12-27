package mesh

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	wardenv1 "warden/gen/warden/v1"
)

const (
	maxPeers       = 256
	maxRelays      = 8
	maxServerIDLen = 64
)

// config is a validated SyncMesh. The zero value means no mesh.
type config struct {
	address netip.Addr
	prefix  netip.Prefix // masked
	port    uint16
	peers   []peerConfig
}

type peerConfig struct {
	serverID string
	key      Key
	allowed  netip.Addr
	endpoint string // host:port, may be empty
	relays   []relayConfig
}

type relayConfig struct{ serverID, endpoint string }

func (c config) empty() bool { return !c.address.IsValid() }

// parseConfig refuses anything that would let a peer claim more than one mesh
// address, or an address that is not the mesh's to give.
func parseConfig(spec *wardenv1.SyncMesh, self Key) (config, error) {
	if spec.GetAddress() == "" {
		return config{}, nil
	}
	p, err := netip.ParsePrefix(spec.GetAddress())
	if err != nil {
		return config{}, fmt.Errorf("parse mesh address: %w", err)
	}
	if !p.Addr().Is4() || !p.Addr().IsPrivate() || p.Bits() < 12 || p.Bits() > 30 || !p.Masked().Addr().IsPrivate() {
		return config{}, fmt.Errorf("mesh address %s: need a private IPv4 address with a /12 to /30 prefix", p)
	}
	if spec.GetListenPort() == 0 || spec.GetListenPort() > 65535 {
		return config{}, fmt.Errorf("listen port %d is out of range", spec.GetListenPort())
	}
	if len(spec.GetPeers()) > maxPeers {
		return config{}, fmt.Errorf("more than %d peers", maxPeers)
	}
	cfg := config{address: p.Addr(), prefix: p.Masked(), port: uint16(spec.GetListenPort())}
	ids, keys, addrs := map[string]bool{}, map[Key]bool{self: true}, map[netip.Addr]bool{p.Addr(): true}
	for i, sp := range spec.GetPeers() {
		peer, err := parsePeer(sp, cfg.prefix)
		if err != nil {
			return config{}, fmt.Errorf("peer %d: %w", i, err)
		}
		switch {
		case ids[peer.serverID]:
			return config{}, fmt.Errorf("peer %d: duplicate server id", i)
		case keys[peer.key]:
			return config{}, fmt.Errorf("peer %d: public key is duplicated or is this server's", i)
		case addrs[peer.allowed]:
			return config{}, fmt.Errorf("peer %d: allowed ip %s is duplicated or is this server's", i, peer.allowed)
		}
		ids[peer.serverID], keys[peer.key], addrs[peer.allowed] = true, true, true
		cfg.peers = append(cfg.peers, peer)
	}
	return cfg, nil
}

func parsePeer(sp *wardenv1.MeshPeer, prefix netip.Prefix) (peerConfig, error) {
	peer := peerConfig{serverID: sp.GetServerId(), endpoint: sp.GetEndpoint()}
	if peer.serverID == "" || len(peer.serverID) > maxServerIDLen {
		return peer, errors.New("server id is empty or too long")
	}
	key, err := parseKey(sp.GetPublicKey())
	if err != nil {
		return peer, err
	}
	peer.key = key
	s := sp.GetAllowedIp()
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.IsSingleIP() {
			return peer, fmt.Errorf("allowed ip %q is not one host address", s)
		}
		peer.allowed = p.Addr()
	} else if peer.allowed, err = netip.ParseAddr(s); err != nil {
		return peer, fmt.Errorf("allowed ip %q is not one host address", s)
	}
	if !prefix.Contains(peer.allowed) || peer.allowed == prefix.Addr() {
		return peer, fmt.Errorf("allowed ip %s is outside the mesh %s", peer.allowed, prefix)
	}
	if peer.endpoint != "" {
		if err := checkEndpoint(peer.endpoint); err != nil {
			return peer, err
		}
	}
	if sp.GetDirectOnly() {
		return peer, nil
	}
	if len(sp.GetRelays()) > maxRelays {
		return peer, fmt.Errorf("more than %d relays", maxRelays)
	}
	for _, r := range sp.GetRelays() {
		if r.GetServerId() == "" || len(r.GetServerId()) > maxServerIDLen {
			return peer, errors.New("relay server id is empty or too long")
		}
		if err := checkEndpoint(r.GetEndpoint()); err != nil {
			return peer, err
		}
		peer.relays = append(peer.relays, relayConfig{r.GetServerId(), r.GetEndpoint()})
	}
	return peer, nil
}

func parseKey(s string) (Key, error) {
	k, err := wgtypes.ParseKey(s)
	if err != nil || k == (wgtypes.Key{}) {
		return Key{}, errors.New("public key is not a WireGuard key")
	}
	return Key(k), nil
}

func checkEndpoint(s string) error {
	host, port, err := net.SplitHostPort(s)
	if err != nil || len(s) > 260 {
		return fmt.Errorf("endpoint %.64q is not host:port", s)
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return fmt.Errorf("endpoint %.64q has a bad port", s)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() || ip.Zone() != "" {
			return fmt.Errorf("endpoint %.64q is not a usable address", s)
		}
		return nil
	}
	if host == "" || strings.Trim(host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.") != "" {
		return fmt.Errorf("endpoint %.64q has a bad host name", s)
	}
	return nil
}
