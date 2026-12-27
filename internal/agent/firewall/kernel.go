package firewall

import (
	"context"
	"net/netip"
	"time"

	"warden/internal/agent/firewall/plan"
)

// kernel is what the manager needs from the machine. Every method that changes
// nftables does so in one transaction.
type kernel interface {
	// replaceMain swaps table inet warden for t, or removes it when t is nil.
	replaceMain(t *plan.Table) error
	// mainState reports whether the table exists and the revision stamped on it.
	mainState() (present bool, revision uint64, err error)
	replaceIsolation(t *plan.Table) error
	isolationPresent() (bool, error)
	// replaceSets replaces the contents of named sets of the main table.
	replaceSets(sets []plan.Set) error
	// updateHosts adds or re-times, and removes, elements of the host ban sets.
	updateHosts(add []plan.Element, remove []netip.Addr) error

	// bridges lists every interface of kind bridge.
	bridges() ([]string, error)
	// uplinks lists the interfaces that carry a default route, per family.
	uplinks() (v4, v6 []string, err error)
	addresses(iface string) ([]netip.Addr, error)
	// routedVia reports whether replies to a would leave through iface.
	routedVia(a netip.Addr, iface string) bool
	// networkChanges signals whenever an interface or a route changes.
	networkChanges(ctx context.Context) (<-chan struct{}, error)

	flowSet(name string) ([]flowEntry, error)
	deleteFlowKeys(name string, keys []flowKey) error
	// conntrackUsage reports how full the connection tracking table is; ok is
	// false when the kernel does not track connections.
	conntrackUsage() (count, limit uint64, ok bool)
	// connections calls fn for every tracked connection without holding them all.
	connections(ctx context.Context, fn func(connection)) error
	deleteConnections(ctx context.Context, match func(connection) bool) error
}

// rollbackTimer runs the rollback of a revision later, in a process that does
// not depend on this one.
type rollbackTimer interface {
	// check reports why a timer could not do its job, before anything changes.
	check() error
	start(ctx context.Context, revision uint64, after time.Duration) error
	stop(ctx context.Context, revision uint64) error
	active(ctx context.Context, revision uint64) (bool, error)
}

type flowKey struct {
	Source netip.Addr
	Proto  uint8
	Port   uint16
}

type flowEntry struct {
	flowKey
	Packets uint64
	Timeout time.Duration // the element's lifetime
	Expires time.Duration // what is left of it
}

// connection is the original direction of a tracked connection.
type connection struct {
	Source, Destination netip.Addr
	Proto               uint8
	Port                uint16 // original destination port
	Replied             bool
}
