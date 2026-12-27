package firewall

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/userdata"
	"github.com/mdlayher/netlink"
	vnl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"warden/internal/agent/firewall/plan"
)

// linuxKernel holds no state: every call opens its own netlink sockets, in the
// network namespace of the process.
type linuxKernel struct{}

// socketBytes is large enough to send 100k set elements in one transaction and
// to hold the acknowledgement of every message of it.
const socketBytes = 64 << 20

// elementsPerMessage keeps each netlink attribute below its 64 KiB limit.
const elementsPerMessage = 500

func newConn() (*nftables.Conn, error) {
	return nftables.New(nftables.WithSockOptions(func(c *netlink.Conn) error {
		raw, err := c.SyscallConn()
		if err != nil {
			return err
		}
		var serr error
		err = raw.Control(func(fd uintptr) {
			serr = errors.Join(
				unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, socketBytes),
				unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, socketBytes),
				unix.SetsockoptInt(int(fd), unix.SOL_NETLINK, unix.NETLINK_CAP_ACK, 1),
			)
		})
		return errors.Join(err, serr)
	}))
}

func table(name string) *nftables.Table {
	return &nftables.Table{Family: nftables.TableFamilyINet, Name: name}
}

func (k linuxKernel) replaceMain(t *plan.Table) error {
	return k.replaceTable(plan.TableMain, t)
}

func (k linuxKernel) replaceIsolation(t *plan.Table) error {
	return k.replaceTable(plan.TableIsolate, t)
}

// replaceTable deletes and recreates one table within a transaction, so packets
// see either the old content or the new.
func (linuxKernel) replaceTable(name string, t *plan.Table) error {
	c, err := newConn()
	if err != nil {
		return err
	}
	tbl := table(name)
	// Adding first makes the deletion succeed when there was no table.
	c.AddTable(tbl)
	c.DelTable(tbl)
	if t != nil {
		if err := build(c, c.AddTable(table(name)), t); err != nil {
			return fmt.Errorf("build table %s: %w", name, err)
		}
	}
	if err := c.Flush(); err != nil {
		return fmt.Errorf("replace table %s: %w", name, err)
	}
	return nil
}

func addrType(f plan.Family) nftables.SetDatatype {
	if f == plan.FamilyV6 {
		return nftables.TypeIP6Addr
	}
	return nftables.TypeIPAddr
}

func nftSet(tbl *nftables.Table, s plan.Set) (*nftables.Set, error) {
	out := &nftables.Set{Table: tbl, Name: s.Name}
	switch s.Kind {
	case plan.SetInterfaces:
		// Without the byte order nft lists the names reversed.
		out.KeyType, out.KeyByteOrder = nftables.TypeIFName, binaryutil.NativeEndian
	case plan.SetHosts:
		out.KeyType, out.HasTimeout = addrType(s.Family), true
	case plan.SetRanges:
		out.KeyType, out.HasTimeout, out.Interval = addrType(s.Family), true, true
	case plan.SetFlows:
		key, err := nftables.ConcatSetType(addrType(s.Family), nftables.TypeInetProto, nftables.TypeInetService)
		if err != nil {
			return nil, err
		}
		out.KeyType, out.Concatenation = key, true
		out.Dynamic, out.HasTimeout, out.Size, out.Timeout = true, true, s.Size, s.Timeout
	case plan.SetSources:
		out.KeyType = addrType(s.Family)
		out.Dynamic, out.HasTimeout, out.Size, out.Timeout = true, true, s.Size, s.Timeout
	default:
		return nil, fmt.Errorf("set %s has unknown kind %d", s.Name, s.Kind)
	}
	return out, nil
}

func ifname(name string) []byte {
	b := make([]byte, unix.IFNAMSIZ)
	copy(b, name)
	return b
}

// rangeElements encodes an inclusive range as nftables does: its first key and
// an end marker one past its last, omitted at the top of the address space. The
// kernel refuses a timeout on the marker and removes it with its start.
func rangeElements(from, to []byte, timeout time.Duration) []nftables.SetElement {
	out := []nftables.SetElement{{Key: from, Timeout: timeout}}
	end := slices.Clone(to)
	for i := len(end) - 1; i >= 0; i-- {
		end[i]++
		if end[i] != 0 {
			return append(out, nftables.SetElement{Key: end, IntervalEnd: true})
		}
	}
	return out
}

func setElements(s plan.Set) []nftables.SetElement {
	var out []nftables.SetElement
	for _, name := range s.Interfaces {
		out = append(out, nftables.SetElement{Key: ifname(name)})
	}
	for _, e := range s.Elements {
		if s.Kind == plan.SetRanges {
			out = append(out, rangeElements(e.From.AsSlice(), e.To.AsSlice(), e.Timeout)...)
		} else {
			out = append(out, nftables.SetElement{Key: e.From.AsSlice(), Timeout: e.Timeout})
		}
	}
	return out
}

func inChunks(s *nftables.Set, elements []nftables.SetElement, fn func(*nftables.Set, []nftables.SetElement) error) error {
	for chunk := range slices.Chunk(elements, elementsPerMessage) {
		if err := fn(s, chunk); err != nil {
			return fmt.Errorf("set %s: %w", s.Name, err)
		}
	}
	return nil
}

func (linuxKernel) replaceSets(sets []plan.Set) error {
	c, err := newConn()
	if err != nil {
		return err
	}
	for _, s := range sets {
		ns, err := nftSet(table(plan.TableMain), s)
		if err != nil {
			return err
		}
		c.FlushSet(ns)
		if err := inChunks(ns, setElements(s), c.SetAddElements); err != nil {
			return err
		}
	}
	return c.Flush()
}

// updateHosts re-times elements by adding, deleting and adding again, the only
// form that works whether or not the element exists: a plain add leaves the old
// timeout and a plain delete of a missing element fails the transaction.
func (linuxKernel) updateHosts(add []plan.Element, remove []netip.Addr) error {
	c, err := newConn()
	if err != nil {
		return err
	}
	for _, f := range []plan.Family{plan.FamilyV4, plan.FamilyV6} {
		name := plan.SetBan4
		if f == plan.FamilyV6 {
			name = plan.SetBan6
		}
		s, err := nftSet(table(plan.TableMain), plan.Set{Name: name, Kind: plan.SetHosts, Family: f})
		if err != nil {
			return err
		}
		var bare, timed []nftables.SetElement
		for _, e := range add {
			if e.From.Is4() == (f == plan.FamilyV4) {
				bare = append(bare, nftables.SetElement{Key: e.From.AsSlice()})
				timed = append(timed, nftables.SetElement{Key: e.From.AsSlice(), Timeout: e.Timeout})
			}
		}
		for _, a := range remove {
			if a.Is4() == (f == plan.FamilyV4) {
				bare = append(bare, nftables.SetElement{Key: a.AsSlice()})
			}
		}
		if err := errors.Join(
			inChunks(s, bare, c.SetAddElements),
			inChunks(s, bare, c.SetDeleteElements),
			inChunks(s, timed, c.SetAddElements),
		); err != nil {
			return err
		}
	}
	return c.Flush()
}

func findTable(c *nftables.Conn, name string) (*nftables.Table, error) {
	tables, err := c.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return nil, fmt.Errorf("list tables: %w", err)
	}
	for _, t := range tables {
		if t.Name == name {
			return t, nil
		}
	}
	return nil, nil
}

func (linuxKernel) mainState() (bool, uint64, error) {
	c, err := newConn()
	if err != nil {
		return false, 0, err
	}
	tbl, err := findTable(c, plan.TableMain)
	if err != nil || tbl == nil {
		return false, 0, err
	}
	rules, err := c.GetRules(tbl, &nftables.Chain{Name: "pre", Table: tbl})
	if errors.Is(err, unix.ENOENT) {
		return true, 0, nil
	}
	if err != nil {
		return true, 0, fmt.Errorf("read rules: %w", err)
	}
	if len(rules) == 0 {
		return true, 0, nil
	}
	comment, _ := userdata.GetString(rules[0].UserData, udataComment)
	rev, _ := plan.Revision(comment)
	return true, rev, nil
}

func (linuxKernel) isolationPresent() (bool, error) {
	c, err := newConn()
	if err != nil {
		return false, err
	}
	t, err := findTable(c, plan.TableIsolate)
	return t != nil, err
}

func (linuxKernel) flowSet(name string) ([]flowEntry, error) {
	c, err := newConn()
	if err != nil {
		return nil, err
	}
	tbl, err := findTable(c, plan.TableMain)
	if err != nil || tbl == nil {
		return nil, err
	}
	s, err := c.GetSetByName(tbl, name)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get set %s: %w", name, err)
	}
	elements, err := c.GetSetElements(s)
	if err != nil {
		return nil, fmt.Errorf("read set %s: %w", name, err)
	}
	var out []flowEntry
	for _, e := range elements {
		// Each part of a concatenated key is padded to four bytes.
		n := len(e.Key) - 8
		if n != 4 && n != 16 {
			continue
		}
		addr, _ := netip.AddrFromSlice(e.Key[:n])
		entry := flowEntry{
			flowKey: flowKey{addr, e.Key[n], binary.BigEndian.Uint16(e.Key[n+4:])},
			Timeout: e.Timeout,
			Expires: e.Expires,
		}
		if entry.Timeout == 0 {
			entry.Timeout = s.Timeout
		}
		if e.Counter != nil {
			entry.Packets = e.Counter.Packets
		}
		out = append(out, entry)
	}
	return out, nil
}

func (linuxKernel) deleteFlowKeys(name string, keys []flowKey) error {
	c, err := newConn()
	if err != nil {
		return err
	}
	family := plan.FamilyV4
	if name == plan.SetSeen6 || name == plan.SetBlocked6 {
		family = plan.FamilyV6
	}
	s, err := nftSet(table(plan.TableMain), plan.Set{Name: name, Kind: plan.SetFlows, Family: family})
	if err != nil {
		return err
	}
	elements := make([]nftables.SetElement, len(keys))
	for i, k := range keys {
		a := k.Source.AsSlice()
		key := make([]byte, len(a)+8)
		copy(key, a)
		key[len(a)] = k.Proto
		binary.BigEndian.PutUint16(key[len(a)+4:], k.Port)
		elements[i] = nftables.SetElement{Key: key}
	}
	// Adding first covers elements that expired in the meantime.
	if err := errors.Join(inChunks(s, elements, c.SetAddElements), inChunks(s, elements, c.SetDeleteElements)); err != nil {
		return err
	}
	return c.Flush()
}

func (linuxKernel) bridges() ([]string, error) {
	links, err := vnl.LinkList()
	if err != nil && !errors.Is(err, vnl.ErrDumpInterrupted) {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	var out []string
	for _, l := range links {
		if l.Type() == "bridge" {
			out = append(out, l.Attrs().Name)
		}
	}
	return out, nil
}

func (linuxKernel) addresses(iface string) ([]netip.Addr, error) {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, nil // no such interface: the server is not in the mesh
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr())
		}
	}
	return out, nil
}

func (linuxKernel) routedVia(a netip.Addr, iface string) bool {
	link, err := vnl.LinkByName(iface)
	if err != nil {
		return false
	}
	routes, err := vnl.RouteGet(net.IP(a.AsSlice()))
	return err == nil && len(routes) > 0 && routes[0].LinkIndex == link.Attrs().Index
}

func (linuxKernel) uplinks() (v4, v6 []string, err error) {
	links, err := vnl.LinkList()
	if err != nil && !errors.Is(err, vnl.ErrDumpInterrupted) {
		return nil, nil, fmt.Errorf("list interfaces: %w", err)
	}
	names := map[int]string{}
	for _, l := range links {
		names[l.Attrs().Index] = l.Attrs().Name
	}
	var found [2][]string
	for i, family := range []int{vnl.FAMILY_V4, vnl.FAMILY_V6} {
		// Every table, as providers with several addresses use policy routing.
		routes, err := vnl.RouteListFiltered(family, &vnl.Route{Table: unix.RT_TABLE_UNSPEC}, vnl.RT_FILTER_TABLE)
		if err != nil && !errors.Is(err, vnl.ErrDumpInterrupted) {
			return nil, nil, fmt.Errorf("list routes: %w", err)
		}
		for _, r := range routes {
			if r.Type != unix.RTN_UNICAST || r.Dst != nil && !isDefault(r.Dst) {
				continue
			}
			indexes := []int{r.LinkIndex}
			for _, hop := range r.MultiPath {
				indexes = append(indexes, hop.LinkIndex)
			}
			for _, index := range indexes {
				if name, ok := names[index]; ok && !slices.Contains(found[i], name) {
					found[i] = append(found[i], name)
				}
			}
		}
	}
	return found[0], found[1], nil
}

func isDefault(n *net.IPNet) bool {
	ones, _ := n.Mask.Size()
	return ones == 0
}

func (linuxKernel) networkChanges(ctx context.Context) (<-chan struct{}, error) {
	out := make(chan struct{}, 1)
	signal := func() {
		select {
		case out <- struct{}{}:
		default:
		}
	}
	links := func() (chan vnl.LinkUpdate, error) {
		c := make(chan vnl.LinkUpdate, 64)
		return c, vnl.LinkSubscribe(c, ctx.Done())
	}
	routes := func() (chan vnl.RouteUpdate, error) {
		c := make(chan vnl.RouteUpdate, 64)
		return c, vnl.RouteSubscribe(c, ctx.Done())
	}
	linkUpdates, err := links()
	if err != nil {
		return nil, fmt.Errorf("subscribe to interface changes: %w", err)
	}
	routeUpdates, err := routes()
	if err != nil {
		return nil, fmt.Errorf("subscribe to route changes: %w", err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); forward(ctx, linkUpdates, links, signal) }()
	go func() { defer wg.Done(); forward(ctx, routeUpdates, routes, signal) }()
	go func() { wg.Wait(); close(out) }()
	return out, nil
}

// forward signals for every update until ctx ends.
func forward[T any](ctx context.Context, updates chan T, subscribe func() (chan T, error), signal func()) {
	for {
		select {
		case <-ctx.Done():
			// The library closes updates once ctx is done; drain so it can.
			for range updates {
			}
			return
		case _, ok := <-updates:
			if !ok {
				// The socket overflowed. Subscribe again; if that fails, the
				// caller's periodic refresh still runs.
				next, err := subscribe()
				if err != nil {
					<-ctx.Done()
					return
				}
				updates = next
			}
			signal()
		}
	}
}
