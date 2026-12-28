// Package ops holds every use case of the hub. The HTTP API and the MCP server
// both call it, and it decides what an Actor may do, so neither can reach a
// path the other would have been refused.
package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/gateway"
	"warden/internal/hub/store"
	"warden/internal/signer"
)

// Codes of an Error, as docs/api.md names them.
const (
	CodeInvalid     = "invalid"
	CodeForbidden   = "forbidden"
	CodeNotFound    = "not_found"
	CodeConflict    = "conflict"
	CodeRateLimited = "rate_limited"
	CodeStandby     = "standby"
	CodeUnavailable = "unavailable"
)

// Error is a refusal a caller can show. Any other error is internal.
type Error struct {
	Code    string
	Message string // Vietnamese
	Reason  string // stable name of the refusal, when a page may act on it
}

func (e *Error) Error() string { return "ops: " + e.Code + ": " + e.Message }

// Is matches errors of the same code.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Code == e.Code
}

// Errors callers can test for with errors.Is.
var (
	ErrInvalid     = &Error{Code: CodeInvalid, Message: "Invalid request"}
	ErrForbidden   = &Error{Code: CodeForbidden, Message: "Not allowed"}
	ErrNotFound    = &Error{Code: CodeNotFound, Message: "Not found"}
	ErrConflict    = &Error{Code: CodeConflict, Message: "State has changed"}
	ErrRateLimited = &Error{Code: CodeRateLimited, Message: "Rate limit exceeded"}
	ErrStandby     = &Error{Code: CodeStandby, Message: "Standby hub is read-only"}
	ErrUnavailable = &Error{Code: CodeUnavailable, Message: "Not available yet"}
)

func invalid(format string, a ...any) error {
	return &Error{Code: CodeInvalid, Message: fmt.Sprintf(format, a...)}
}
func conflict(format string, a ...any) error {
	return &Error{Code: CodeConflict, Message: fmt.Sprintf(format, a...)}
}
func forbidden(format string, a ...any) error {
	return &Error{Code: CodeForbidden, Message: fmt.Sprintf(format, a...)}
}
func unavailable(format string, a ...any) error {
	return &Error{Code: CodeUnavailable, Message: fmt.Sprintf(format, a...)}
}

// ActorKind says whether a person or an AI client is asking.
type ActorKind string

// Kinds of actor.
const (
	KindUser ActorKind = "user"
	KindAI   ActorKind = "ai"
)

// Actor is who is asking, as the API or MCP authenticated them.
type Actor struct {
	Kind ActorKind
	ID   string // user ID (the signer's), or AI client ID
	Name string
	Role string     // of a user: store.RoleOwner, RoleOperator or RoleViewer
	Addr netip.Addr // where the request came from, when known
	// Session is the hash of the browser session's token, when there is one.
	Session []byte

	Level     string   // of an AI client: store.AIRead, AIPropose or AIAct
	Tools     []string // of an AI client; act tools must be listed
	ServerIDs []string // of an AI client; empty means every server
}

// UserActor describes a signed-in person.
func UserActor(id, name, role string) Actor {
	return Actor{Kind: KindUser, ID: id, Name: name, Role: role}
}

// AIActor describes an authenticated AI client.
func AIActor(c store.AIClient) Actor {
	return Actor{Kind: KindAI, ID: c.ID, Name: c.Name, Level: c.Level, Tools: c.Tools, ServerIDs: c.ServerIDs}
}

var roleRank = map[string]int{store.RoleViewer: 1, store.RoleOperator: 2, store.RoleOwner: 3}
var levelRank = map[string]int{store.AIRead: 1, store.AIPropose: 2, store.AIAct: 3}

// person allows only a person with at least the role. An AI client is never one.
func person(a Actor, role string) error {
	if a.Kind != KindUser || a.ID == "" || roleRank[a.Role] == 0 || roleRank[a.Role] < roleRank[role] {
		return ErrForbidden
	}
	return nil
}

// reader allows any person, and an AI client that may use the tool.
func reader(a Actor, tool string) error {
	if a.Kind == KindUser {
		return person(a, store.RoleViewer)
	}
	if a.Kind != KindAI || a.ID == "" || levelRank[a.Level] == 0 || (len(a.Tools) > 0 && !slices.Contains(a.Tools, tool)) {
		return ErrForbidden
	}
	return nil
}

func (a Actor) scoped() bool { return a.Kind == KindAI && len(a.ServerIDs) > 0 }

func (a Actor) sees(serverID string) bool {
	return !a.scoped() || slices.Contains(a.ServerIDs, serverID)
}

func (a Actor) label() string {
	if a.Name != "" {
		return a.Name
	}
	return a.ID
}

// Signer is the part of warden-signer the hub uses; client.Client satisfies it.
type Signer interface {
	Approve(ctx context.Context, payloads [][]byte, assertion []byte) ([]*wardenv1.SignedCommand, error)
	ApplyChange(ctx context.Context, change signer.Change, assertion []byte) (*signer.ChangeResult, error)
	IssueSSHCertificate(ctx context.Context, req signer.SSHRequest) (*signer.SSHResult, error)
	Passkeys(ctx context.Context) (signer.PasskeysResponse, error)
	PublicKeys(ctx context.Context) (signer.PublicKeys, error)
}

// Directory mirrors the signer's registry, which is the authority, into the
// hub's own users and passkeys. names holds the labels people gave new
// passkeys, keyed by base64url credential ID.
type Directory interface {
	Sync(ctx context.Context, keys []signer.Passkey, names map[string]string) error
}

// Releases describes a published agent version for one architecture, "amd64" or
// "arm64".
type Releases func(ctx context.Context, version, arch string) (*wardenv1.UpdateAgent, error)

// Takeover promotes a standby; *ha.Controller does the promoting. TakeOver must
// promote this hub and then call DeliverTakeover, with the same operation ID and
// commands, on a Service that runs on the promoted store.
type Takeover interface {
	Term() uint64 // the highest term seen
	// Latest fetches the newest verified copy, within a bounded time, and says
	// who is in it. TakeOver must then install that copy or a newer one.
	Latest(ctx context.Context) (Latest, error)
	TakeOver(ctx context.Context, approvedBy, operationID string, signed []*wardenv1.SignedCommand) error
}

// Latest is what a takeover would install.
type Latest struct {
	Servers []store.Server
	DataAt  time.Time // how new the copy's data is
	// Fetched is false when the replica could not be read just now.
	Fetched bool
}

// Config configures a Service.
type Config struct {
	Store     *store.Store
	Gateway   *gateway.Gateway
	Signer    Signer
	Directory Directory
	Releases  Releases // nil when agent updates are not set up
	Takeover  Takeover // nil when this hub can never be a standby
	// ReplicationConfigured and PeerConfigured describe the hub's own setup.
	ReplicationConfigured bool
	// Peer is the other hub of a pair, or nil.
	Peer *wardenv1.TrustedHub
	// RPID is the passkeys' domain.
	RPID string
	// HubURL is the address servers install the agent from.
	HubURL string
	// CAFingerprint is the SHA-256 of the hub's CA certificate, which the
	// install command pins. Without it no server can be added.
	CAFingerprint [32]byte
	// HubPort is the port isolated servers may still reach, 8443 when zero.
	HubPort uint32
	// SuggestAfter is how long after starting the firewall suggestions are
	// first computed, and SuggestEvery how often after that: 30 seconds and
	// five minutes when zero.
	SuggestAfter, SuggestEvery time.Duration
	// SignerTimeout bounds each call to warden-signer, 10 seconds when zero.
	SignerTimeout time.Duration
	// ConfirmWithin is how long a firewall change waits to be kept.
	ConfirmWithin time.Duration

	// SignOut ends the terminals and event streams of a user, but those of the
	// browser session keep; optional.
	SignOut func(userID string, keep []byte)

	// The rest are optional parts of the hub; a use case whose part is missing
	// answers unavailable.
	Replication Replication
	Probes      Prober
	Defence     Defence
	Alerts      Alerts
	RestoreTest RestoreTest
	Recordings  Recordings
	// Disk reads the room left for the hub's state; nil skips the check.
	Disk func() (DiskSpace, error)

	Changed func(kind, id string)
	Log     *slog.Logger
	Now     func() time.Time
}

// Service carries out use cases. It is safe for concurrent use.
type Service struct {
	cfg   Config
	store *store.Store
	gw    *gateway.Gateway
	log   *slog.Logger
	now   func() time.Time

	// mu orders approvals and is held across calls to the signer. Nothing that
	// agents or Tick drive may take it.
	mu sync.Mutex
	// opMu orders the progress of operations. It may be taken under mu, never
	// the other way round, and no call to another process is made under it.
	opMu      sync.Mutex
	revMu     sync.Mutex // guards the stored firewall revision
	termMu    sync.Mutex // guards terminals
	terminals map[string]*terminal
	held      map[string]heldTakeover // takeover approvals, never stored
	quotaMu   sync.Mutex
	checkMu   sync.Mutex // one check of a kind at a time
	work      sync.WaitGroup
}

// New returns a Service and takes the gateway's results.
func New(cfg Config) (*Service, error) {
	if cfg.Store == nil || cfg.Gateway == nil || cfg.Signer == nil || cfg.Directory == nil || cfg.RPID == "" {
		return nil, errors.New("ops: store, gateway, signer, directory and RP ID are required")
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.ConfirmWithin == 0 {
		cfg.ConfirmWithin = 60 * time.Second
	}
	if cfg.HubPort == 0 {
		cfg.HubPort = 8443
	}
	if cfg.SuggestAfter <= 0 {
		cfg.SuggestAfter = 30 * time.Second
	}
	if cfg.SuggestEvery <= 0 {
		cfg.SuggestEvery = 5 * time.Minute
	}
	if cfg.SignerTimeout == 0 {
		cfg.SignerTimeout = defaultSignerTimeout
	}
	cfg.Signer = boundedSigner{cfg.Signer, cfg.SignerTimeout}
	s := &Service{cfg: cfg, store: cfg.Store, gw: cfg.Gateway, log: cfg.Log, now: cfg.Now,
		terminals: map[string]*terminal{}, held: map[string]heldTakeover{}}
	cfg.Gateway.OnResult(s.onResult)
	return s, nil
}

// Run advances operations and refreshes suggestions until ctx ends, then waits
// for the work it started.
func (s *Service) Run(ctx context.Context) error {
	fast := time.NewTicker(5 * time.Second)
	// Soon after a start, so that agents have reconnected, and a hub that is
	// restarted often still has suggestions.
	slow := time.NewTimer(s.cfg.SuggestAfter)
	defer s.work.Wait()
	defer fast.Stop()
	defer slow.Stop()
	for {
		var err error
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-fast.C:
			err = s.Tick(ctx)
		case <-slow.C:
			err = s.RefreshSuggestions(ctx)
			slow.Reset(s.cfg.SuggestEvery)
		}
		if err != nil && ctx.Err() == nil && !errors.Is(err, store.ErrReadOnly) && !errors.Is(err, ErrStandby) {
			s.log.Error("periodic job", "error", err)
		}
	}
}

// writable refuses changes on a standby hub.
func (s *Service) writable(ctx context.Context) error {
	_, standby, err := s.gw.Leadership(ctx)
	if err != nil {
		return err
	}
	if standby {
		return ErrStandby
	}
	return nil
}

// change authorizes a person's change.
func (s *Service) change(ctx context.Context, a Actor, role string) error {
	if err := person(a, role); err != nil {
		return err
	}
	return s.writable(ctx)
}

func (s *Service) audit(ctx context.Context, a Actor, action, target, detail string) error {
	kind := store.ActorUser
	switch a.Kind {
	case KindAI:
		kind = store.ActorAI
	case "":
		kind, a.Name = store.ActorHub, s.gw.HubID()
	}
	if _, err := s.store.AppendAudit(ctx, store.AuditEntry{
		ActorType: kind, Actor: a.label(), Action: action, Target: clean(s.gw.Named(ctx, target), 300), Detail: clean(detail, 1000),
	}); err != nil {
		return fmt.Errorf("append audit: %w", lookup(err))
	}
	return nil
}

func (s *Service) changed(kind, id string) {
	if s.cfg.Changed != nil {
		s.cfg.Changed(kind, id)
	}
}

// clean bounds free text and removes control characters.
func clean(v string, n int) string {
	v = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(v, "?"))
	if r := []rune(v); len(r) > n {
		v = string(r[:n])
	}
	return v
}

// decode reads params strictly: an unknown field is a mistake, not noise.
func decode(params json.RawMessage, v any) error {
	if len(params) == 0 {
		params = json.RawMessage("{}")
	}
	if len(params) > 256<<10 {
		return invalid("Parameter is too large")
	}
	d := json.NewDecoder(strings.NewReader(string(params)))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return invalid("Parameter cannot be read")
	}
	return nil
}

// lookup turns the store's refusals into ours.
func lookup(err error) error {
	switch {
	case errors.Is(err, store.ErrReadOnly):
		return ErrStandby
	case errors.Is(err, store.ErrNotFound):
		return ErrNotFound
	case errors.Is(err, store.ErrConflict):
		return ErrConflict
	case errors.Is(err, store.ErrInvalid):
		return ErrInvalid
	}
	return err
}
