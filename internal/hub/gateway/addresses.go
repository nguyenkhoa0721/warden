package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/store"
)

// A compromised agent must not get an address of its choice into other servers'
// rules. What it reports about itself is therefore only a claim, until the hub
// sees the server connect from that address or a person confirms it.

const (
	eventAddressConflict = "address.conflict"
	maxConfirmed         = 64
	maxHostKeys          = 8
)

// ErrAddressRefused says an address cannot be attributed to a server: it
// belongs to something else, or the server does not report it.
var ErrAddressRefused = errors.New("gateway: address refused")

func confirmedKey(serverID string) string { return "internal.confirmed." + serverID }

func hostKeysKey(serverID string) string { return "internal.hostkeys." + serverID }

// Trusted is what of a server's addresses may open a firewall, and what is
// only claimed.
type Trusted struct {
	Public      []netip.Addr
	Private     []netip.Addr
	Egress      []netip.Addr // seen by the hub
	Unconfirmed []string
}

func (g *Gateway) stringList(ctx context.Context, key string) ([]string, error) {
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
	return list, nil
}

func (g *Gateway) setStringList(ctx context.Context, key string, list []string) error {
	b, err := json.Marshal(list)
	if err == nil {
		err = g.store.SetSetting(ctx, key, b)
	}
	if err != nil {
		return fmt.Errorf("store setting %s: %w", key, err)
	}
	return nil
}

// infrastructure names what the fleet's own addresses may never be.
type infrastructure struct {
	hubs, admins, cloudflare []netip.Prefix
}

func (i infrastructure) owner(a netip.Addr) string {
	has := func(list []netip.Prefix) bool {
		return slices.ContainsFunc(list, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	switch {
	case has(i.hubs):
		return "hub"
	case has(i.admins):
		return "admin addresses"
	case has(i.cloudflare):
		return "Cloudflare"
	}
	return ""
}

func (g *Gateway) infrastructure(ctx context.Context) (infrastructure, error) {
	admins, err := g.cidrSetting(ctx, SettingAdminCIDRs)
	if err != nil {
		return infrastructure{}, err
	}
	cloudflare, err := g.cidrSetting(ctx, SettingCloudflareCIDRs)
	return infrastructure{g.cfg.HubCIDRs, slices.Concat(g.cfg.AdminCIDRs, admins), cloudflare}, err
}

// claim is one server's hold on an address.
type claim struct {
	server store.Server
	// private is a private address the server only says it has, which means
	// something inside its own provider network alone.
	private bool
}

// collides reports whether two claims of one address cannot both be true.
func (c claim) collides(other claim) bool {
	if c.server.ID == other.server.ID {
		return false
	}
	if c.private && other.private {
		return c.server.PrivateNetwork != "" && c.server.PrivateNetwork == other.server.PrivateNetwork
	}
	return true
}

// Trust sorts every server's addresses into those that may open a firewall and
// those that are only claimed.
func (g *Gateway) Trust(ctx context.Context, servers []store.Server) (map[string]Trusted, error) {
	infra, err := g.infrastructure(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]Trusted, len(servers))
	held := map[netip.Addr][]claim{}
	for _, s := range servers {
		confirmed, err := g.stringList(ctx, confirmedKey(s.ID))
		if err != nil {
			return nil, err
		}
		var t Trusted
		seen := addrs(s.EgressIPs)
		vouched := slices.Concat(seen, addrs(confirmed))
		sort := func(reported []netip.Addr, private bool) (trusted []netip.Addr) {
			for _, a := range reported {
				if infra.owner(a) != "" || !slices.Contains(vouched, a) {
					t.Unconfirmed = append(t.Unconfirmed, a.String())
					continue
				}
				trusted = append(trusted, a)
				held[a] = append(held[a], claim{s, private && !slices.Contains(seen, a)})
			}
			return trusted
		}
		t.Public, t.Private = sort(addrs(s.PublicIPs), false), sort(addrs(s.PrivateIPs), true)
		for _, a := range seen {
			if infra.owner(a) == "" {
				t.Egress = append(t.Egress, a)
				if !slices.Contains(t.Public, a) && !slices.Contains(t.Private, a) {
					held[a] = append(held[a], claim{server: s})
				}
			}
		}
		out[s.ID] = t
	}
	// Two servers can end up with one address when a person edits networks.
	// Neither then gets it.
	for a, claims := range held {
		for i, c := range claims {
			if !slices.ContainsFunc(claims[i+1:], c.collides) && !slices.ContainsFunc(claims[:i], c.collides) {
				continue
			}
			t := out[c.server.ID]
			drop := func(v netip.Addr) bool { return v == a }
			t.Public = slices.DeleteFunc(t.Public, drop)
			t.Private = slices.DeleteFunc(t.Private, drop)
			t.Egress = slices.DeleteFunc(t.Egress, drop)
			t.Unconfirmed = append(t.Unconfirmed, a.String())
			out[c.server.ID] = t
		}
	}
	for id, t := range out {
		slices.Sort(t.Unconfirmed)
		t.Unconfirmed = slices.Compact(t.Unconfirmed)
		out[id] = t
	}
	return out, nil
}

// holdings is what is needed to judge claims, read once for many of them.
type holdings struct {
	infra   infrastructure
	servers []store.Server
	trusted map[string]Trusted
}

func (g *Gateway) holdings(ctx context.Context, servers []store.Server) (holdings, error) {
	infra, err := g.infrastructure(ctx)
	if err != nil {
		return holdings{}, err
	}
	trusted, err := g.Trust(ctx, servers)
	return holdings{infra, servers, trusted}, err
}

// owner says what already holds an address a server claims, or "".
func (h holdings) owner(self store.Server, a netip.Addr, private bool) string {
	if owner := h.infra.owner(a); owner != "" {
		return owner
	}
	mine := claim{self, private}
	for _, s := range h.servers {
		t := h.trusted[s.ID]
		theirs := claim{server: s, private: slices.Contains(t.Private, a) && !slices.Contains(t.Egress, a)}
		if (slices.Contains(t.Public, a) || slices.Contains(t.Private, a) || slices.Contains(t.Egress, a)) && mine.collides(theirs) {
			return "server " + s.Name
		}
	}
	return ""
}

// refuseAddress raises a high incident, once while it stays open.
func (g *Gateway) refuseAddress(ctx context.Context, s store.Server, a netip.Addr, owner string) {
	title := fmt.Sprintf("Server %s claims address %s, which belongs to %s", s.Name, a, owner)
	g.detectMu.Lock()
	defer g.detectMu.Unlock()
	open, err := g.store.Incidents(ctx, store.IncidentFilter{ServerID: s.ID, Statuses: []string{store.IncidentOpen}},
		store.PageRequest{Limit: store.MaxLimit})
	if err != nil {
		g.log.Error("list incidents", "server_id", s.ID, "error", err)
		return
	}
	if slices.ContainsFunc(open.Items, func(i store.Incident) bool { return i.Title == title }) {
		return
	}
	id := store.NewID()
	_, err = g.store.InsertEvents(ctx, []store.Event{{ID: id, At: g.now(), ReceivedAt: g.now(), ServerID: s.ID,
		Kind: eventAddressConflict, Severity: wardenv1.Severity_SEVERITY_HIGH, Title: title, Subject: a.String()}})
	if err == nil {
		var in store.Incident
		in, err = g.store.CreateIncident(ctx, store.Incident{ServerID: s.ID, Title: title, Severity: "high", Score: 100}, []string{id})
		if err == nil {
			g.notifyIncident(ctx, in)
			g.changed("incident", in.ID)
		}
	}
	if err != nil {
		g.log.Error("raise address incident", "server_id", s.ID, "error", err)
	}
}

func (g *Gateway) fleetServer(ctx context.Context, serverID string) (store.Server, []store.Server, error) {
	servers, err := g.store.Servers(ctx)
	if err != nil {
		return store.Server{}, nil, fmt.Errorf("list servers: %w", err)
	}
	i := slices.IndexFunc(servers, func(s store.Server) bool { return s.ID == serverID })
	if i < 0 {
		return store.Server{}, nil, store.ErrNotFound
	}
	return servers[i], servers, nil
}

// claimed drops the reported addresses that belong to something else.
func (g *Gateway) claimed(ctx context.Context, serverID string, reported []string, private bool) []string {
	g.addrMu.Lock()
	defer g.addrMu.Unlock()
	self, servers, err := g.fleetServer(ctx, serverID)
	var h holdings
	if err == nil {
		h, err = g.holdings(ctx, servers)
	}
	if err != nil {
		g.log.Error("check reported addresses", "server_id", serverID, "error", err)
		return nil
	}
	var out []string
	for _, a := range addrs(reported) {
		if owner := h.owner(self, a, private); owner != "" {
			g.refuseAddress(ctx, self, a, owner)
			continue
		}
		out = append(out, a.String())
	}
	return out
}

// seenFrom records the address an authenticated connection came from.
func (g *Gateway) seenFrom(ctx context.Context, serverID string, remote netip.Addr) {
	if g.cfg.BehindProxy || !remote.IsValid() || !remote.IsGlobalUnicast() {
		return
	}
	if ips := g.claimed(ctx, serverID, []string{remote.String()}, false); len(ips) > 0 {
		g.setAddresses(ctx, serverID, store.AddressEgress, ips)
		return
	}
	// The previous address is no longer where the server is either.
	g.setAddresses(ctx, serverID, store.AddressEgress, nil)
}

// ConfirmAddresses records that a person says these reported addresses are the
// server's. It confirms all of them or none.
func (g *Gateway) ConfirmAddresses(ctx context.Context, serverID string, ips []string) error {
	g.addrMu.Lock()
	defer g.addrMu.Unlock()
	self, servers, err := g.fleetServer(ctx, serverID)
	if err != nil {
		return err
	}
	confirmed, err := g.stringList(ctx, confirmedKey(serverID))
	if err != nil {
		return err
	}
	h, err := g.holdings(ctx, servers)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, c := range confirmed {
		have[c] = true
	}
	for _, raw := range ips {
		a, err := netip.ParseAddr(raw)
		if err != nil {
			return fmt.Errorf("%w: %q is not an address", ErrAddressRefused, clip(raw, 50))
		}
		a = a.Unmap()
		private := slices.Contains(addrs(self.PrivateIPs), a)
		if !private && !slices.Contains(addrs(self.PublicIPs), a) {
			return fmt.Errorf("%w: %s does not report %s", ErrAddressRefused, self.Name, a)
		}
		if owner := h.owner(self, a, private); owner != "" {
			g.refuseAddress(ctx, self, a, owner)
			return fmt.Errorf("%w: %s belongs to %s", ErrAddressRefused, a, owner)
		}
		have[a.String()] = true
	}
	list := slices.Sorted(maps.Keys(have))
	if len(list) > maxConfirmed {
		return fmt.Errorf("%w: too many addresses", ErrAddressRefused)
	}
	return g.setStringList(ctx, confirmedKey(serverID), list)
}

// forgetIdentity drops what was learned about the machine behind a server,
// when it is enrolled again or removed.
func (g *Gateway) forgetIdentity(ctx context.Context, serverID string) {
	for _, key := range []string{confirmedKey(serverID), hostKeysKey(serverID)} {
		if err := g.store.DeleteSetting(ctx, key); err != nil && !errors.Is(err, store.ErrNotFound) {
			g.log.Warn("forget server identity", "server_id", serverID, "error", err)
		}
	}
}

// keepHostKeys keeps the SSH host keys a server showed first and tells a person
// when it shows others.
func (g *Gateway) keepHostKeys(ctx context.Context, serverID, name string, reported []string) {
	var keys []string
	for _, line := range reported[:min(len(reported), maxHostKeys)] {
		if len(line) > 2048 {
			continue
		}
		if k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line)); err == nil {
			keys = append(keys, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))))
		}
	}
	if len(keys) == 0 {
		return
	}
	slices.Sort(keys)
	kept, err := g.stringList(ctx, hostKeysKey(serverID))
	switch {
	case err != nil:
		g.log.Error("read host keys", "server_id", serverID, "error", err)
	case kept == nil:
		if err := g.setStringList(ctx, hostKeysKey(serverID), keys); err != nil {
			g.log.Error("keep host keys", "server_id", serverID, "error", err)
		}
	case !slices.Equal(kept, keys):
		g.notify(ctx, Notification{Kind: "host_key_changed", Severity: wardenv1.Severity_SEVERITY_HIGH, ServerID: serverID,
			Title: "SSH host key of server " + name + " differs from the first one"})
	}
}

// HostKeys returns the SSH host keys the server showed when it enrolled.
func (g *Gateway) HostKeys(ctx context.Context, serverID string) ([]ssh.PublicKey, error) {
	lines, err := g.stringList(ctx, hostKeysKey(serverID))
	if err != nil {
		return nil, err
	}
	var out []ssh.PublicKey
	for _, line := range lines {
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			return nil, fmt.Errorf("read host keys: %w", err)
		}
		out = append(out, k)
	}
	return out, nil
}
