package firewall

import (
	"fmt"
	"net/netip"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"
	"golang.org/x/sys/unix"

	"warden/internal/agent/firewall/plan"
)

// metaIIFKind is the kernel's NFT_META_IIFKIND, which x/sys does not define.
const metaIIFKind = expr.MetaKey(26)

// udataComment is libnftnl's NFTNL_UDATA_RULE_COMMENT.
const udataComment = userdata.Type(0)

const (
	dynsetAdd    = 0
	dynsetUpdate = 1
)

// builder turns a planned table into the messages of one transaction.
type builder struct {
	c     *nftables.Conn
	table *nftables.Table
	sets  map[string]*nftables.Set
	extra int // sets created for the rules
}

func build(c *nftables.Conn, tbl *nftables.Table, t *plan.Table) error {
	b := &builder{c: c, table: tbl, sets: map[string]*nftables.Set{}}
	for _, s := range t.Sets {
		ns, err := nftSet(tbl, s)
		if err != nil {
			return err
		}
		if err := c.AddSet(ns, nil); err != nil {
			return fmt.Errorf("set %s: %w", s.Name, err)
		}
		if err := inChunks(ns, setElements(s), c.SetAddElements); err != nil {
			return err
		}
		b.sets[s.Name] = ns
	}
	hooks := map[plan.Hook]*nftables.ChainHook{
		plan.HookPrerouting: nftables.ChainHookPrerouting,
		plan.HookForward:    nftables.ChainHookForward,
		plan.HookOutput:     nftables.ChainHookOutput,
	}
	for _, chain := range t.Chains {
		policy := nftables.ChainPolicyAccept
		if chain.Drop {
			policy = nftables.ChainPolicyDrop
		}
		nc := c.AddChain(&nftables.Chain{
			Name: chain.Name, Table: tbl, Type: nftables.ChainTypeFilter,
			Hooknum: hooks[chain.Hook], Priority: nftables.ChainPriorityRef(nftables.ChainPriority(chain.Priority)),
			Policy: &policy,
		})
		for i, r := range chain.Rules {
			exprs, err := b.rule(r)
			if err != nil {
				return fmt.Errorf("chain %s rule %d: %w", chain.Name, i, err)
			}
			nr := &nftables.Rule{Table: tbl, Chain: nc, Exprs: exprs}
			if r.Comment != "" {
				nr.UserData = userdata.AppendString(nil, udataComment, r.Comment)
			}
			c.AddRule(nr)
		}
	}
	return nil
}

// list creates a set holding the values one rule matches against.
func (b *builder) list(key nftables.SetDatatype, interval bool, elements []nftables.SetElement) (*nftables.Set, error) {
	b.extra++
	s := &nftables.Set{Table: b.table, Name: fmt.Sprintf("l%d", b.extra), KeyType: key, Interval: interval}
	if err := b.c.AddSet(s, nil); err != nil {
		return nil, err
	}
	return s, inChunks(s, elements, b.c.SetAddElements)
}

func (b *builder) named(name string) (*nftables.Set, error) {
	s := b.sets[name]
	if s == nil {
		return nil, fmt.Errorf("unknown set %s", name)
	}
	return s, nil
}

func lookup(s *nftables.Set, invert bool) *expr.Lookup {
	return &expr.Lookup{SourceRegister: unix.NFT_REG_1, SetName: s.Name, SetID: s.ID, Invert: invert}
}

func compare(data []byte) *expr.Cmp {
	return &expr.Cmp{Op: expr.CmpOpEq, Register: unix.NFT_REG_1, Data: data}
}

func meta(key expr.MetaKey) *expr.Meta { return &expr.Meta{Key: key, Register: unix.NFT_REG_1} }

func loadAddr(f plan.Family, source bool) *expr.Payload {
	offset, length := uint32(12), uint32(4)
	if !source {
		offset = 16
	}
	if f == plan.FamilyV6 {
		offset, length = 8, 16
		if !source {
			offset = 24
		}
	}
	return &expr.Payload{DestRegister: unix.NFT_REG_1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: length}
}

func loadPort(source bool, register uint32) *expr.Payload {
	offset := uint32(2)
	if source {
		offset = 0
	}
	return &expr.Payload{DestRegister: register, Base: expr.PayloadBaseTransportHeader, Offset: offset, Len: 2}
}

// flowKeyExprs loads source, protocol and destination port into consecutive
// registers, the layout of a concatenated set key.
func flowKeyExprs(f plan.Family) []expr.Any {
	proto, port := uint32(unix.NFT_REG32_00+1), uint32(unix.NFT_REG32_00+2)
	if f == plan.FamilyV6 {
		proto, port = unix.NFT_REG32_00+4, unix.NFT_REG32_00+5
	}
	return []expr.Any{
		loadAddr(f, true),
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: proto},
		loadPort(false, port),
	}
}

func (b *builder) addresses(f plan.Family, source bool, prefixes []netip.Prefix) ([]expr.Any, error) {
	out := []expr.Any{loadAddr(f, source)}
	if len(prefixes) == 1 {
		p := prefixes[0]
		if !p.IsSingleIP() {
			n := p.Addr().BitLen() / 8
			mask := make([]byte, n)
			for i := range p.Bits() {
				mask[i/8] |= 0x80 >> (i % 8)
			}
			out = append(out, &expr.Bitwise{SourceRegister: unix.NFT_REG_1, DestRegister: unix.NFT_REG_1, Len: uint32(n), Mask: mask, Xor: make([]byte, n)})
		}
		return append(out, compare(p.Addr().AsSlice())), nil
	}
	var elements []nftables.SetElement
	for _, p := range prefixes {
		elements = append(elements, rangeElements(p.Addr().AsSlice(), plan.LastAddr(p).AsSlice(), 0)...)
	}
	s, err := b.list(addrType(f), true, elements)
	if err != nil {
		return nil, err
	}
	return append(out, lookup(s, false)), nil
}

func (b *builder) ports(source bool, ports []plan.PortRange) ([]expr.Any, error) {
	out := []expr.Any{loadPort(source, unix.NFT_REG_1)}
	be := binaryutil.BigEndian.PutUint16
	if len(ports) == 1 {
		p := ports[0]
		if p.First == p.Last {
			return append(out, compare(be(p.First))), nil
		}
		return append(out, &expr.Range{Op: expr.CmpOpEq, Register: unix.NFT_REG_1, FromData: be(p.First), ToData: be(p.Last)}), nil
	}
	var elements []nftables.SetElement
	for _, p := range ports {
		elements = append(elements, rangeElements(be(p.First), be(p.Last), 0)...)
	}
	s, err := b.list(nftables.TypeInetService, true, elements)
	if err != nil {
		return nil, err
	}
	return append(out, lookup(s, false)), nil
}

func (b *builder) iface(key expr.MetaKey, m *plan.Interface) ([]expr.Any, error) {
	out := []expr.Any{meta(key)}
	if m.Set != "" {
		s, err := b.named(m.Set)
		if err != nil {
			return nil, err
		}
		return append(out, lookup(s, m.Negate)), nil
	}
	cmp := compare(ifname(m.Name))
	if m.Negate {
		cmp.Op = expr.CmpOpNeq
	}
	return append(out, cmp), nil
}

// dockerBridge compares the interface kind and name. The name is padded with
// zeros to 16 bytes, so a fifteenth byte that is not zero means "br-" is
// followed by exactly the twelve characters Docker uses: br-ex or br-lan do not
// pass.
func dockerBridge() []expr.Any {
	return []expr.Any{
		meta(metaIIFKind), compare(ifname("bridge")),
		meta(expr.MetaKeyIIFNAME), compare([]byte("br-")),
		meta(expr.MetaKeyIIFNAME),
		&expr.Bitwise{SourceRegister: unix.NFT_REG_1, DestRegister: unix.NFT_REG_1, Len: unix.IFNAMSIZ,
			Mask: []byte{14: 0xff, 15: 0}, Xor: make([]byte, unix.IFNAMSIZ)},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: unix.NFT_REG_1, Data: make([]byte, unix.IFNAMSIZ)},
	}
}

func limit(l *plan.Limit) *expr.Limit {
	return &expr.Limit{Type: expr.LimitTypePkts, Rate: l.Rate, Unit: expr.LimitTimeSecond, Burst: l.Burst, Over: l.Over}
}

func (b *builder) rule(r plan.Rule) ([]expr.Any, error) {
	var out []expr.Any
	add := func(e []expr.Any, err error) error {
		out = append(out, e...)
		return err
	}
	if r.In != nil {
		if err := add(b.iface(expr.MetaKeyIIFNAME, r.In)); err != nil {
			return nil, err
		}
	}
	if r.DockerBridge {
		out = append(out, dockerBridge()...)
	}
	if r.Out != nil {
		if err := add(b.iface(expr.MetaKeyOIFNAME, r.Out)); err != nil {
			return nil, err
		}
	}
	if r.Initiator {
		// Zero is the original direction.
		out = append(out,
			&expr.Ct{Key: expr.CtKeyDIRECTION, Register: unix.NFT_REG_1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: unix.NFT_REG_1, Data: []byte{0}})
	}
	if r.CT != 0 {
		out = append(out,
			&expr.Ct{Key: expr.CtKeySTATE, Register: unix.NFT_REG_1},
			&expr.Bitwise{SourceRegister: unix.NFT_REG_1, DestRegister: unix.NFT_REG_1, Len: 4,
				Mask: binaryutil.NativeEndian.PutUint32(uint32(r.CT)), Xor: make([]byte, 4)},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: unix.NFT_REG_1, Data: make([]byte, 4)})
	}
	if r.Family != plan.FamilyAny {
		nfproto := byte(unix.NFPROTO_IPV4)
		if r.Family == plan.FamilyV6 {
			nfproto = unix.NFPROTO_IPV6
		}
		out = append(out, meta(expr.MetaKeyNFPROTO), compare([]byte{nfproto}))
	}
	if len(r.Source) > 0 {
		if err := add(b.addresses(r.Family, true, r.Source)); err != nil {
			return nil, err
		}
	}
	if r.SourceSet != "" {
		s, err := b.named(r.SourceSet)
		if err != nil {
			return nil, err
		}
		out = append(out, loadAddr(r.Family, true), lookup(s, false))
	}
	if len(r.Dest) > 0 {
		if err := add(b.addresses(r.Family, false, r.Dest)); err != nil {
			return nil, err
		}
	}
	if r.DestSet != "" {
		s, err := b.named(r.DestSet)
		if err != nil {
			return nil, err
		}
		out = append(out, loadAddr(r.Family, false), lookup(s, false))
	}
	if r.Proto != 0 {
		out = append(out, meta(expr.MetaKeyL4PROTO), compare([]byte{r.Proto}))
	}
	if len(r.SPorts) > 0 {
		if err := add(b.ports(true, r.SPorts)); err != nil {
			return nil, err
		}
	}
	if len(r.DPorts) > 0 {
		if err := add(b.ports(false, r.DPorts)); err != nil {
			return nil, err
		}
	}
	if len(r.ICMPTypes) > 0 {
		var elements []nftables.SetElement
		for _, t := range r.ICMPTypes {
			elements = append(elements, nftables.SetElement{Key: []byte{t}})
		}
		s, err := b.list(nftables.TypeICMP6Type, false, elements)
		if err != nil {
			return nil, err
		}
		out = append(out, &expr.Payload{DestRegister: unix.NFT_REG_1, Base: expr.PayloadBaseTransportHeader, Len: 1}, lookup(s, false))
	}
	if r.Lookup != nil {
		s, err := b.named(r.Lookup.Set)
		if err != nil {
			return nil, err
		}
		out = append(append(out, flowKeyExprs(r.Family)...), lookup(s, r.Lookup.Negate))
	}
	for _, rec := range r.Records {
		s, err := b.named(rec.Set)
		if err != nil {
			return nil, err
		}
		if s.Concatenation {
			out = append(out, flowKeyExprs(r.Family)...)
		} else {
			out = append(out, loadAddr(r.Family, true))
		}
		d := &expr.Dynset{SrcRegKey: unix.NFT_REG_1, SetName: s.Name, SetID: s.ID, Operation: dynsetAdd}
		if rec.Refresh {
			d.Operation = dynsetUpdate
		}
		if rec.Limit != nil {
			d.Exprs = append(d.Exprs, limit(rec.Limit))
		}
		if rec.Counter {
			d.Exprs = append(d.Exprs, &expr.Counter{})
		}
		out = append(out, d)
	}
	if r.Limit != nil {
		out = append(out, limit(r.Limit))
	}
	if r.Counter {
		out = append(out, &expr.Counter{})
	}
	switch r.Verdict {
	case plan.VerdictAccept:
		out = append(out, &expr.Verdict{Kind: expr.VerdictAccept})
	case plan.VerdictDrop:
		out = append(out, &expr.Verdict{Kind: expr.VerdictDrop})
	}
	return out, nil
}
