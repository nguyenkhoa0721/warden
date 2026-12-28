// Package policy turns the firewall table people edit into the exact ruleset
// each server must enforce. It is pure: no I/O, no clock, no randomness.
package policy

import (
	"net/netip"

	wardenv1 "warden/gen/warden/v1"
)

// EndpointType says how an Endpoint's value is read.
type EndpointType string

const (
	EndpointAny    EndpointType = "any"
	EndpointServer EndpointType = "server" // value is a server ID
	EndpointGroup  EndpointType = "group"  // value is a group ID
	EndpointCIDR   EndpointType = "cidr"
	EndpointList   EndpointType = "list" // value is ListCloudflare or ListAdmins
)

// Named address lists an Endpoint can refer to.
const (
	ListCloudflare = "cloudflare"
	ListAdmins     = "admins"
)

// Endpoint is one side of a rule.
type Endpoint struct {
	Type  EndpointType `json:"type"`
	Value string       `json:"value,omitempty"`
}

// Path is the network a rule's traffic takes.
type Path string

const (
	PathIP        Path = "ip"
	PathWireGuard Path = "wireguard"
)

// Rule is one row of the firewall table. Anything no rule allows is dropped.
type Rule struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Source   Endpoint `json:"source"`
	Target   Endpoint `json:"target"`   // server or group
	Protocol string   `json:"protocol"` // "tcp" or "udp"
	Ports    string   `json:"ports"`    // "80,443,8000-8010"
	Path     Path     `json:"path"`
	Locked   bool     `json:"locked"` // required access; cannot be edited
}

// Server is what the compiler needs to know about a machine.
type Server struct {
	ID         string
	Name       string
	GroupIDs   []string
	PublicIPs  []netip.Addr
	PrivateIPs []netip.Addr
	EgressIPs  []netip.Addr // what other machines see as the source
	// PrivateNetwork names the provider network the private IPs belong to.
	// Two servers may use private addresses only when it is equal and set.
	PrivateNetwork string
	MeshIP         netip.Addr
	SSHPort        uint16
	IsController   bool
	RelayPort      uint16 // UDP; 0 when it is not a relay
	Mode           wardenv1.FirewallMode
	ListeningPorts []uint16
}

// Fleet is everything a compilation depends on.
type Fleet struct {
	Servers       []Server
	Hubs          []netip.Prefix
	Admins        []netip.Prefix
	Cloudflare    []netip.Prefix
	WireGuardPort uint16
}

// Warning tells a person about a risk in a policy. It does not block saving.
type Warning struct {
	Level    string `json:"level"` // "info", "warning" or "danger"
	RuleID   string `json:"rule_id,omitempty"`
	ServerID string `json:"server_id,omitempty"`
	Text     string `json:"text"` // Vietnamese, shown as is
	// Reason is a stable name for what is warned of, for a page to act on.
	Reason string `json:"reason,omitempty"`
}

// Stable reasons of errors and warnings. docs/api.md lists them.
const (
	ReasonNoAdminAddress    = "no_admin_address"
	ReasonAdminAccessLost   = "admin_access_lost"
	ReasonControllerUnknown = "controller_address_unknown"
	ReasonControllerLost    = "controller_access_lost"
	ReasonSSHPort           = "ssh_port_mismatch"
	ReasonNoRuleset         = "no_ruleset"
	ReasonInvalidRule       = "invalid_rule"
	ReasonBlockingOff       = "blocking_off"
	ReasonBanNeedsApproval  = "ban_needs_approval"
)

// Error is a refusal a person reads: Text is Vietnamese and says what to do.
type Error struct {
	Reason string
	Text   string
}

func (e *Error) Error() string { return e.Text }
