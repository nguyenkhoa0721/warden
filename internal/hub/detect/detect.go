// Package detect turns agent events and metrics into findings, incidents and
// alerts. It does no I/O; the clock is passed in.
//
// Everything in an event was written by a server that may be compromised, so
// attributes are only matched and quoted, never trusted.
package detect

import (
	"fmt"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/core"
)

const (
	low      = wardenv1.Severity_SEVERITY_LOW
	high     = wardenv1.Severity_SEVERITY_HIGH
	critical = wardenv1.Severity_SEVERITY_CRITICAL
)

// Context is what the hub already knows, as far as detection needs it.
type Context interface {
	// Source reports whether this address, and its network operator, have
	// been seen on the server before. An implementation without ASN data
	// returns asnKnown true.
	Source(serverID string, ip netip.Addr) (ipKnown, asnKnown bool)
	KeyKnown(serverID, fingerprint string) bool
	// UsualHour reports whether the user normally logs in at this time.
	UsualHour(serverID, user string, at time.Time) bool
	// IssuedSession reports whether the hub issued a terminal certificate with
	// this key ID for this server, valid at that time.
	IssuedSession(serverID, certKeyID string, at time.Time) bool
	Maintenance(serverID string, at time.Time) bool
	// Peer reports which other managed server the address belongs to, as the
	// server would see it, with both names.
	Peer(serverID string, ip netip.Addr) (peerID, peerName, name string, ok bool)
	// TrapKey reports whether the fingerprint is a planted key of any server.
	TrapKey(fingerprint string) bool
	TrapUser(serverID, user string) bool
	// Approved reports whether a job, port, container or module is in the
	// accepted baseline. kind is the event kind.
	Approved(serverID, kind, subject string) bool
}

// StaticContext is a fixed Context. Its zero value says nothing is unusual.
type StaticContext struct {
	UnknownIP, UnknownASN, UnknownKey, UnusualHour, InMaintenance bool
	// Sets keyed by certificate key ID, fingerprint, user and event subject.
	Sessions, TrapKeys, TrapUsers, ApprovedSubjects map[string]bool
	// Peers maps an address to the ID of the server it belongs to.
	Peers map[string]string
}

// Peer implements Context.
func (c StaticContext) Peer(_ string, ip netip.Addr) (string, string, string, bool) {
	id, ok := c.Peers[ip.String()]
	return id, id, "this", ok
}

// Source implements Context.
func (c StaticContext) Source(string, netip.Addr) (bool, bool) { return !c.UnknownIP, !c.UnknownASN }

// KeyKnown implements Context.
func (c StaticContext) KeyKnown(string, string) bool { return !c.UnknownKey }

// UsualHour implements Context.
func (c StaticContext) UsualHour(string, string, time.Time) bool { return !c.UnusualHour }

// IssuedSession implements Context.
func (c StaticContext) IssuedSession(_, id string, _ time.Time) bool { return c.Sessions[id] }

// Maintenance implements Context.
func (c StaticContext) Maintenance(string, time.Time) bool { return c.InMaintenance }

// TrapKey implements Context.
func (c StaticContext) TrapKey(f string) bool { return c.TrapKeys[f] }

// TrapUser implements Context.
func (c StaticContext) TrapUser(_, u string) bool { return c.TrapUsers[u] }

// Approved implements Context.
func (c StaticContext) Approved(_, _, subject string) bool { return c.ApprovedSubjects[subject] }

// Action is a suggested next step. Action names are those of POST /approvals.
type Action struct {
	Action string         `json:"action"`
	Label  string         `json:"label"`
	Params map[string]any `json:"params"`
}

// Finding is one rule matching one event.
type Finding struct {
	RuleID   string
	Severity wardenv1.Severity
	Score    int
	// ScoreOnly findings raise an incident's score but never open one.
	ScoreOnly bool
	// Freeze means the evidence qualifies the workload for automatic freezing,
	// if the owner turned that on.
	Freeze bool
	// Package marks changes made by a package manager; they collapse into one
	// entry.
	Package bool
	// SameAs, when set, is shared by findings that report one deed; an incident
	// scores them once.
	SameAs   string
	ServerID string
	// About, when a rule sets it, is the server the finding is filed under
	// instead of the one that sent the event.
	About   string
	Subject string
	Title   string // Vietnamese; untrusted parts are quoted
	At      time.Time
	EventID string
	Actions []Action
}

// Rule is one detection. Match returns a finding with at least Title and
// Subject; the engine fills in the rest.
type Rule struct {
	ID       string
	Severity wardenv1.Severity
	// Maintainable rules are expected while someone works on a server, and
	// drop to low severity during maintenance.
	Maintainable bool
	// Volume rules see only rate-limit summaries, the others never do: a
	// summary has none of the fields of the events it stands for.
	Volume        bool
	Match         func(*Input) (Finding, bool)
	Must, MustNot []Example
}

// Input is what a rule sees.
type Input struct {
	ServerID string
	Event    *wardenv1.Event
	At       time.Time
	Context  Context
	state    *state
}

// Example is a built-in case for a rule: Prior events are processed first, and
// the rule must, or must not, fire on Event.
type Example struct {
	Name    string
	Prior   []*wardenv1.Event
	Event   *wardenv1.Event
	Context StaticContext
}

// Rules returns every detection rule.
func Rules() []Rule {
	return []Rule{
		ruleLoginAfterFailures(), ruleRootPassword(), ruleUnknownKey(), ruleUnknownSource(),
		ruleUnusualHour(), ruleForgedTerminal(), rulePeerLogins(),
		ruleUserAdded(), rulePrivilegedGroup(), ruleAuthorizedKey(),
		ruleFileAccounts(), ruleFileSSH(), ruleFileAutostart(), ruleFileImplant(),
		ruleFileSystemBinary(), ruleFileWatched(), rulePackages(),
		ruleJobChanged(), ruleJobRemoved(),
		ruleSuspiciousProcess(), ruleShell(), ruleNewPort(), rulePrivileged(), ruleKernelModule(),
		ruleMiner(),
		ruleTrapTouched(), ruleTrapKey(), ruleTrapUser(),
		ruleSuppressed(), ruleFreezeExpired(),
	}
}

func (in *Input) attr(key string) string {
	v := in.Event.GetAttributes()[key]
	if len(v) > core.MaxAttributeBytes {
		v = v[:core.MaxAttributeBytes]
	}
	return v
}

// subject is the event's subject, bounded.
func (in *Input) subject() string {
	s := in.Event.GetSubject()
	if len(s) > core.MaxAttributeBytes {
		s = s[:core.MaxAttributeBytes]
	}
	return s
}

// Attributes agents set that internal/core does not name.
const (
	attrSuppressed = "suppressed" // how many events of this kind were dropped
	attrLogSource  = "log_source"
	// On a successful login: failed attempts from its source in the last 10
	// minutes, counted by the agent before rate limiting.
	attrRecentFailures = "recent_failures"
)

const maxRecentFailures = 1000

// recentFailures reads the agent's count. Anything but a plain decimal number
// is no count at all.
func (in *Input) recentFailures() int {
	n, err := strconv.ParseUint(in.attr(attrRecentFailures), 10, 32)
	if err != nil {
		return 0
	}
	return int(min(n, maxRecentFailures))
}

// suppressed returns how many events a rate-limit summary stands for, or 0 when
// the event is not a summary.
func suppressed(event *wardenv1.Event) uint64 {
	n, err := strconv.ParseUint(event.GetAttributes()[attrSuppressed], 10, 64)
	if err != nil {
		return 0
	}
	return n
}

// Teaches reports whether an event may add to what the hub treats as normal
// (known sources and keys, usual hours) or end a suspicion. Any local user can
// write to auth.log, and a summary describes no particular event.
func Teaches(event *wardenv1.Event) bool {
	return event.GetAttributes()[attrLogSource] != "auth.log" && suppressed(event) == 0
}

func (in *Input) is(kinds ...string) bool {
	for _, k := range kinds {
		if in.Event.GetKind() == k {
			return true
		}
	}
	return false
}

// sourceIP returns the login's source address, if it has a readable one.
func (in *Input) sourceIP() (netip.Addr, bool) {
	a, err := netip.ParseAddr(in.attr(core.AttrSourceIP))
	return a.Unmap(), err == nil
}

// filePath is the cleaned path of a file event.
func (in *Input) filePath() string {
	p := in.attr(core.AttrPath)
	if p == "" {
		p = in.subject()
	}
	if p == "" {
		return ""
	}
	return path.Clean(p)
}

func (in *Input) isFile() bool {
	return in.is(core.EventFileChanged, core.EventFileCreated, core.EventFileDeleted)
}

func (in *Input) packageRun() bool { return in.attr(core.AttrPackageRun) == "true" }

// quoteLimit is the most runes of untrusted text a title repeats.
const quoteLimit = 64

// quote makes untrusted text safe to put in a title: bounded, on one line, with
// control and direction characters escaped.
func quote(s string) string {
	n := 0
	for i := 0; i < len(s); {
		_, size := utf8.DecodeRuneInString(s[i:])
		if n++; n > quoteLimit {
			return strconv.QuoteToGraphic(strings.ToValidUTF8(s[:i], "?") + "…")
		}
		i += size
	}
	return strconv.QuoteToGraphic(strings.ToValidUTF8(s, "?"))
}

func isolate(serverID string) Action {
	return Action{"server.isolate", "Isolate server", map[string]any{"server_ids": []string{serverID}}}
}

// processActions offers to kill the process an event names.
func (in *Input) processActions() []Action {
	pid, err1 := strconv.ParseUint(in.attr(core.AttrPID), 10, 32)
	ticks, err2 := strconv.ParseUint(in.attr(core.AttrStartTicks), 10, 64)
	if err1 != nil || err2 != nil || pid < 2 {
		return nil
	}
	return []Action{{"process.kill", "Force-stop process", map[string]any{
		"server_id": in.ServerID, "pid": pid, "start_ticks": ticks,
	}}}
}

// ev builds an example event from attribute pairs.
func ev(kind, subject string, kv ...string) *wardenv1.Event {
	e := &wardenv1.Event{Kind: kind, Subject: subject, Attributes: map[string]string{}}
	for i := 0; i+1 < len(kv); i += 2 {
		e.Attributes[kv[i]] = kv[i+1]
	}
	return e
}

// plural writes a count with its noun in the singular or plural.
func plural[N int | uint64](n N, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
