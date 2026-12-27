// Package plan turns a firewall specification into a plain description of the
// nftables tables Warden owns. It does no I/O, so every decision about what is
// let through can be tested on any machine.
package plan

import (
	"net/netip"
	"time"
)

// Names of the only tables Warden creates or changes. Both are of family inet.
const (
	TableMain    = "warden"
	TableIsolate = "warden_isolate"
)

// Names of the sets in TableMain that are read or updated while it is in force.
const (
	SetTrusted  = "trusted"
	SetUplink   = "uplink"
	SetBan4     = "ban4"
	SetBan6     = "ban6"
	SetBanNet4  = "bannet4"
	SetBanNet6  = "bannet6"
	SetSeen4    = "seen4"
	SetSeen6    = "seen6"
	SetBlocked4 = "blocked4"
	SetBlocked6 = "blocked6"
)

// Names of the sets in TableIsolate.
const (
	SetPeer4 = "peer4"
	SetPeer6 = "peer6"
)

// WireGuardInterface is the interface Warden's own tunnel uses.
const WireGuardInterface = "wg-warden"

// PathTestPort is where agents answer path tests, inside the tunnel only.
const PathTestPort = 51821

// Family restricts a rule to one address family.
type Family uint8

// Address families. FamilyAny matches both.
const (
	FamilyAny Family = 0
	FamilyV4  Family = 4
	FamilyV6  Family = 6
)

// L4 protocol numbers used by the planner.
const (
	ProtoICMP   uint8 = 1
	ProtoTCP    uint8 = 6
	ProtoUDP    uint8 = 17
	ProtoICMPv6 uint8 = 58
)

// CTState is a set of connection tracking states; a rule matches any of them.
type CTState uint32

// Connection tracking states, with the bit values the kernel uses.
const (
	CTInvalid     CTState = 1
	CTEstablished CTState = 2
	CTRelated     CTState = 4
	CTNew         CTState = 8
)

// Hook is the netfilter hook of a base chain.
type Hook string

// Hooks used by Warden.
const (
	HookPrerouting Hook = "prerouting"
	HookForward    Hook = "forward"
	HookOutput     Hook = "output"
)

// SetKind says what the elements of a set are.
type SetKind uint8

// Set kinds.
const (
	// SetInterfaces holds interface names.
	SetInterfaces SetKind = iota + 1
	// SetHosts is a hash set of single addresses with per-element timeouts.
	SetHosts
	// SetRanges is an interval set of address ranges with per-element timeouts.
	SetRanges
	// SetFlows is filled by rules, keyed on source, protocol and destination port.
	SetFlows
	// SetSources is filled by rules, keyed on source, and holds rate limiters.
	SetSources
)

// Element is an inclusive address range; From equals To for a single host.
// A zero Timeout means the element does not expire.
type Element struct {
	From, To netip.Addr
	Timeout  time.Duration
}

// Set describes a named set.
type Set struct {
	Name       string
	Kind       SetKind
	Family     Family
	Size       uint32        // upper bound for sets filled by rules
	Timeout    time.Duration // default element lifetime for sets filled by rules
	Interfaces []string
	Elements   []Element
}

// Interface matches the input or output interface name.
type Interface struct {
	Name   string // exact name, or empty when Set is used
	Set    string
	Negate bool
}

// PortRange is an inclusive range of ports.
type PortRange struct{ First, Last uint16 }

// Limit is a token bucket measured in packets per second.
type Limit struct {
	Rate  uint64
	Burst uint32
	Over  bool // match when the rate is exceeded rather than while under it
}

// Record adds the packet's key to a set filled by rules.
type Record struct {
	Set     string
	Refresh bool   // restart the element's timeout on every match
	Counter bool   // count packets per element
	Limit   *Limit // limiter kept per element; the rule stops unless it matches
}

// Lookup matches the packet's flow key (source, protocol, destination port)
// against a set of kind SetFlows.
type Lookup struct {
	Set    string
	Negate bool
}

// Verdict ends the processing of a packet. VerdictNone continues with the next rule.
type Verdict uint8

// Verdicts.
const (
	VerdictNone Verdict = iota
	VerdictAccept
	VerdictDrop
)

// Rule is a conjunction of matches followed by actions, evaluated in the order
// the fields are declared.
type Rule struct {
	Comment string
	In, Out *Interface
	// DockerBridge matches an input interface that is a bridge and is named as
	// Docker names the bridge of a network: "br-" and twelve more characters.
	DockerBridge bool
	CT           CTState
	// Initiator matches only what the side that opened a connection sends.
	Initiator bool
	Family    Family
	Source    []netip.Prefix // any of these; all of the rule's Family
	SourceSet string
	Dest      []netip.Prefix
	DestSet   string
	Proto     uint8
	SPorts    []PortRange
	DPorts    []PortRange
	ICMPTypes []uint8
	Lookup    *Lookup
	Records   []Record
	Limit     *Limit
	Counter   bool
	Verdict   Verdict
}

// Chain is a base chain of type filter.
type Chain struct {
	Name     string
	Hook     Hook
	Priority int32
	Drop     bool // policy drop instead of accept
	Rules    []Rule
}

// Table is one inet table.
type Table struct {
	Name   string
	Sets   []Set
	Chains []Chain
}

// Set returns the set with the given name, or nil.
func (t *Table) Set(name string) *Set {
	for i := range t.Sets {
		if t.Sets[i].Name == name {
			return &t.Sets[i]
		}
	}
	return nil
}
