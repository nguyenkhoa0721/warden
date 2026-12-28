package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/store"
	"warden/internal/policy"
)

// Settings that hold address lists, each a JSON array of CIDRs.
const (
	SettingAdminCIDRs      = "network.admin_cidrs"
	SettingCloudflareCIDRs = "network.cloudflare_cidrs"
)

// The mesh's UDP ports. A relay listens apart from WireGuard.
const (
	WireGuardPort = 51820
	RelayPort     = 51821
)

// Port is a listening port as last reported.
type Port struct {
	Protocol  string `json:"protocol"`
	Port      uint32 `json:"port"`
	Address   string `json:"address"`
	Process   string `json:"process"`
	Container string `json:"container"`
}

func (g *Gateway) cidrSetting(ctx context.Context, key string) ([]netip.Prefix, error) {
	b, err := g.store.Setting(ctx, key)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	var list []string
	if err == nil {
		err = json.Unmarshal(b, &list)
	}
	if err != nil {
		return nil, fmt.Errorf("read setting %s: %w", key, err)
	}
	var out []netip.Prefix
	for _, s := range list {
		p, err := ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("read setting %s: %w", key, err)
		}
		out = append(out, p)
	}
	return out, nil
}

// ParsePrefix reads a CIDR or a single address.
func ParsePrefix(s string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("parse address: %w", err)
	}
	return p.Masked(), nil
}

func addrs(list []string) []netip.Addr {
	var out []netip.Addr
	for _, s := range list {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a.Unmap())
		}
	}
	return out
}

// Fleet gathers what compiling the firewall depends on.
func (g *Gateway) Fleet(ctx context.Context) (policy.Fleet, []store.Server, error) {
	f := policy.Fleet{Hubs: g.cfg.HubCIDRs, WireGuardPort: WireGuardPort}
	servers, err := g.store.Servers(ctx)
	if err != nil {
		return f, nil, fmt.Errorf("list servers: %w", err)
	}
	admins, err := g.cidrSetting(ctx, SettingAdminCIDRs)
	if err != nil {
		return f, nil, err
	}
	f.Admins = slices.Concat(g.cfg.AdminCIDRs, admins)
	if f.Cloudflare, err = g.cidrSetting(ctx, SettingCloudflareCIDRs); err != nil {
		return f, nil, err
	}
	relays, err := g.store.Relays(ctx)
	if err != nil {
		return f, nil, fmt.Errorf("list relays: %w", err)
	}
	trusted, err := g.Trust(ctx, servers)
	if err != nil {
		return f, nil, err
	}
	for _, s := range servers {
		t := trusted[s.ID]
		mode := wardenv1.FirewallMode_FIREWALL_MODE_OBSERVE
		if s.FirewallMode == "enforce" {
			mode = wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE
		}
		p := policy.Server{
			ID: s.ID, Name: s.Name, GroupIDs: s.GroupIDs, PublicIPs: t.Public, PrivateIPs: t.Private,
			EgressIPs: t.Egress, PrivateNetwork: s.PrivateNetwork, SSHPort: s.SSHPort, IsController: s.IsController, Mode: mode,
		}
		if slices.ContainsFunc(relays, func(r store.Relay) bool { return r.ServerID == s.ID && r.Enabled }) {
			p.RelayPort = RelayPort
		}
		if a, err := netip.ParseAddr(s.MeshIP); err == nil {
			p.MeshIP = a
		}
		var ports []Port
		if b, _, err := g.store.ServerState(ctx, s.ID, "ports"); err == nil && json.Unmarshal(b, &ports) == nil {
			for _, l := range ports {
				// Nothing outside the server reaches a loopback socket.
				if a, err := netip.ParseAddr(l.Address); err == nil && a.Unmap().IsLoopback() {
					continue
				}
				p.ListeningPorts = append(p.ListeningPorts, uint16(l.Port))
			}
		}
		f.Servers = append(f.Servers, p)
	}
	return f, servers, nil
}

// Addresses lists a server's own addresses as host prefixes.
func Addresses(s policy.Server) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range slices.Concat(s.PublicIPs, s.PrivateIPs, s.EgressIPs, []netip.Addr{s.MeshIP}) {
		if a.IsValid() {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return slices.Compact(out)
}

// neverBanned are ranges that name the server itself or its link, not an
// attacker.
var neverBanned = []string{"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "::/128", "::1/128", "fe80::/10", "ff00::/8"}

// Protected lists every address that must never be banned or cut off: hubs,
// administrators, Cloudflare, every server and the allowlist.
func (g *Gateway) Protected(ctx context.Context) ([]netip.Prefix, error) {
	f, _, err := g.Fleet(ctx)
	if err != nil {
		return nil, err
	}
	out := slices.Concat(f.Hubs, f.Admins, f.Cloudflare)
	for _, c := range neverBanned {
		out = append(out, netip.MustParsePrefix(c))
	}
	for _, s := range f.Servers {
		out = append(out, Addresses(s)...)
	}
	list, err := g.store.Allowlist(ctx)
	if err != nil {
		return nil, fmt.Errorf("read allowlist: %w", err)
	}
	for _, e := range list {
		p, err := ParsePrefix(e.CIDR)
		if err != nil {
			return nil, fmt.Errorf("read allowlist: %w", err)
		}
		out = append(out, p)
	}
	return out, nil
}

// Overlaps reports whether p touches any of the prefixes.
func Overlaps(p netip.Prefix, list []netip.Prefix) bool {
	return slices.ContainsFunc(list, p.Overlaps)
}
