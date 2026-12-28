// Package policy turns the firewall table people edit into the exact ruleset
// each server must enforce. It is pure: no I/O, no clock, no randomness.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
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
// It opens its ports on every server any of the targets stands for, to every
// one of the sources.
type Rule struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Sources  []Endpoint `json:"sources"`
	Targets  []Endpoint `json:"targets"`  // servers and groups
	Protocol string     `json:"protocol"` // "tcp" or "udp"
	Ports    string     `json:"ports"`    // "80,443,8000-8010"
	Path     Path       `json:"path"`
	Locked   bool       `json:"locked"` // required access; cannot be edited
}

// UnmarshalJSON also reads the one-source, one-target form that stored policies
// and earlier clients use. Unknown fields are refused, as this method takes
// over from the decoder that would have refused them.
func (r *Rule) UnmarshalJSON(data []byte) error {
	type plain Rule
	var in struct {
		plain
		Source *Endpoint `json:"source"`
		Target *Endpoint `json:"target"`
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&in); err != nil {
		return err
	}
	if in.Source != nil && in.Sources != nil || in.Target != nil && in.Targets != nil {
		return errors.New(`a rule has either "source" or "sources", and either "target" or "targets"`)
	}
	if in.Source != nil {
		in.Sources = []Endpoint{*in.Source}
	}
	if in.Target != nil {
		in.Targets = []Endpoint{*in.Target}
	}
	*r = Rule(in.plain)
	return nil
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
