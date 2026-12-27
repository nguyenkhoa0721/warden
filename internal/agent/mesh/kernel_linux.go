package mesh

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// routeProtocol marks the routes the mesh owns.
const routeProtocol = 0x57

type linuxKernel struct{ wg *wgctrl.Client }

func newKernel() (kernel, error) {
	wg, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("open wireguard control: %w", err)
	}
	return &linuxKernel{wg: wg}, nil
}

// link returns nil when the interface does not exist.
func link() (netlink.Link, error) {
	l, err := netlink.LinkByName(Interface)
	var notFound netlink.LinkNotFoundError
	if errors.As(err, &notFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("look up %s: %w", Interface, err)
	}
	if l.Type() != "wireguard" {
		return nil, fmt.Errorf("%s exists and is not a wireguard interface", Interface)
	}
	return l, nil
}

func (*linuxKernel) conflict(mesh netip.Prefix) error {
	own := -1
	if l, err := link(); err != nil {
		return err
	} else if l != nil {
		own = l.Attrs().Index
	}
	// Every table, so that routes of other VPNs are seen too.
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return fmt.Errorf("list routes: %w", err)
	}
	for _, r := range routes {
		if r.LinkIndex == own || r.Protocol == routeProtocol || r.Dst == nil {
			continue
		}
		addr, ok := netip.AddrFromSlice(r.Dst.IP)
		bits, _ := r.Dst.Mask.Size()
		if ok && bits > 0 && netip.PrefixFrom(addr.Unmap(), bits).Overlaps(mesh) {
			return fmt.Errorf("%s overlaps the existing route %s", mesh, r.Dst)
		}
	}
	return nil
}

func (k *linuxKernel) ensure(private Key, port uint16, address netip.Addr) error {
	l, err := link()
	if err != nil {
		return err
	}
	if l == nil {
		if err := netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: Interface}}); err != nil {
			return fmt.Errorf("create interface: %w", err)
		}
		if l, err = link(); err != nil || l == nil {
			return errors.Join(errors.New("interface vanished"), err)
		}
	}
	dev, err := k.wg.Device(Interface)
	if err != nil {
		return fmt.Errorf("read device: %w", err)
	}
	if dev.PrivateKey != wgtypes.Key(private) || dev.ListenPort != int(port) {
		key, p := wgtypes.Key(private), int(port)
		if err := k.wg.ConfigureDevice(Interface, wgtypes.Config{PrivateKey: &key, ListenPort: &p}); err != nil {
			return fmt.Errorf("configure device: %w", err)
		}
	}
	want := hostNet(address)
	addrs, err := netlink.AddrList(l, netlink.FAMILY_V4)
	if err != nil {
		return fmt.Errorf("list addresses: %w", err)
	}
	have := false
	for _, a := range addrs {
		if a.IPNet.String() == want.String() {
			have = true
		} else if err := netlink.AddrDel(l, &a); err != nil {
			return fmt.Errorf("remove old address: %w", err)
		}
	}
	if !have {
		if err := netlink.AddrAdd(l, &netlink.Addr{IPNet: want}); err != nil {
			return fmt.Errorf("add address: %w", err)
		}
	}
	if err := netlink.LinkSetUp(l); err != nil {
		return fmt.Errorf("bring interface up: %w", err)
	}
	return nil
}

func hostNet(a netip.Addr) *net.IPNet {
	return &net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(a.BitLen(), a.BitLen())}
}

func (k *linuxKernel) peers() (map[Key]kernelPeer, error) {
	dev, err := k.wg.Device(Interface)
	if err != nil {
		return nil, fmt.Errorf("read device: %w", err)
	}
	out := make(map[Key]kernelPeer, len(dev.Peers))
	for _, p := range dev.Peers {
		kp := kernelPeer{key: Key(p.PublicKey), keepalive: p.PersistentKeepaliveInterval}
		if p.Endpoint != nil {
			kp.endpoint = unmap(p.Endpoint.AddrPort())
		}
		for _, n := range p.AllowedIPs {
			addr, ok := netip.AddrFromSlice(n.IP)
			if bits, _ := n.Mask.Size(); ok {
				kp.allowed = append(kp.allowed, netip.PrefixFrom(addr.Unmap(), bits))
			}
		}
		kp.kernelStats = kernelStats{endpoint: kp.endpoint, rx: p.ReceiveBytes, tx: p.TransmitBytes, lastHandshake: p.LastHandshakeTime}
		out[kp.key] = kp
	}
	return out, nil
}

func (k *linuxKernel) setPeer(p kernelPeer, rekey bool) error {
	cfg := wgtypes.PeerConfig{PublicKey: wgtypes.Key(p.key), ReplaceAllowedIPs: true, PersistentKeepaliveInterval: &p.keepalive}
	for _, a := range p.allowed {
		cfg.AllowedIPs = append(cfg.AllowedIPs, *hostNet(a.Addr()))
	}
	if p.endpoint.IsValid() {
		cfg.Endpoint = net.UDPAddrFromAddrPort(p.endpoint)
	}
	if rekey {
		// Dropping the peer discards its session; adding it with a keepalive
		// makes WireGuard handshake at once.
		if err := k.removePeer(p.key); err != nil {
			return err
		}
	}
	if err := k.wg.ConfigureDevice(Interface, wgtypes.Config{Peers: []wgtypes.PeerConfig{cfg}}); err != nil {
		return fmt.Errorf("configure peer: %w", err)
	}
	return nil
}

func (k *linuxKernel) removePeer(key Key) error {
	if l, err := link(); err != nil || l == nil {
		return err
	}
	err := k.wg.ConfigureDevice(Interface, wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: wgtypes.Key(key), Remove: true}}})
	if err != nil {
		return fmt.Errorf("remove peer: %w", err)
	}
	return nil
}

func ownRoutes() ([]netlink.Route, error) {
	r, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Protocol: routeProtocol}, netlink.RT_FILTER_PROTOCOL)
	if err != nil {
		return nil, fmt.Errorf("list mesh routes: %w", err)
	}
	return r, nil
}

func (*linuxKernel) routes(mesh netip.Prefix, hosts []netip.Addr) error {
	l, err := link()
	if err != nil || l == nil {
		return errors.Join(errors.New("no interface"), err)
	}
	want := []netlink.Route{{
		Dst:      &net.IPNet{IP: mesh.Addr().AsSlice(), Mask: net.CIDRMask(mesh.Bits(), 32)},
		Type:     unix.RTN_UNREACHABLE,
		Protocol: routeProtocol,
	}}
	for _, h := range hosts {
		want = append(want, netlink.Route{Dst: hostNet(h), LinkIndex: l.Attrs().Index, Scope: netlink.SCOPE_LINK, Protocol: routeProtocol})
	}
	for _, r := range want {
		if err := netlink.RouteReplace(&r); err != nil {
			return fmt.Errorf("add route %s: %w", r.Dst, err)
		}
	}
	have, err := ownRoutes()
	if err != nil {
		return err
	}
	for _, r := range have {
		if r.Dst != nil && !slices.ContainsFunc(want, func(w netlink.Route) bool { return w.Dst.String() == r.Dst.String() }) {
			if err := netlink.RouteDel(&r); err != nil {
				return fmt.Errorf("delete route %s: %w", r.Dst, err)
			}
		}
	}
	return nil
}

func (*linuxKernel) setMTU(mtu int) error {
	l, err := link()
	if err != nil || l == nil {
		return errors.Join(errors.New("no interface"), err)
	}
	if l.Attrs().MTU == mtu {
		return nil
	}
	return netlink.LinkSetMTU(l, mtu)
}

func (*linuxKernel) remove() error {
	l, err := link()
	if err != nil {
		return err
	}
	if l != nil {
		if err := netlink.LinkDel(l); err != nil {
			return fmt.Errorf("delete interface: %w", err)
		}
	}
	have, err := ownRoutes()
	if err != nil {
		return err
	}
	for _, r := range have {
		if err := netlink.RouteDel(&r); err != nil {
			return fmt.Errorf("delete route %s: %w", r.Dst, err)
		}
	}
	return nil
}

func (*linuxKernel) outgoingMTU(dst netip.Addr) int {
	routes, err := netlink.RouteGet(dst.AsSlice())
	if err != nil || len(routes) == 0 {
		return 0
	}
	l, err := netlink.LinkByIndex(routes[0].LinkIndex)
	if err != nil || l.Attrs().Name == Interface {
		return 0
	}
	return l.Attrs().MTU
}

func (*linuxKernel) localAddr(dst netip.Addr) netip.Addr { return sourceFor(dst) }

// sourceFor asks the routing table which address would be used. Connecting a
// UDP socket sends nothing.
func sourceFor(dst netip.Addr) netip.Addr {
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst, 9)))
	if err != nil {
		return netip.Addr{}
	}
	defer c.Close()
	a, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.Addr{}
	}
	return a.AddrPort().Addr().Unmap()
}
