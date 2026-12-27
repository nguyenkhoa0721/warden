package app

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"warden/internal/hub/alert"
	"warden/internal/hub/api"
	"warden/internal/hub/auth"
	"warden/internal/hub/store"
)

const (
	// refusalWindow is how often one address may add a refusal to the log.
	refusalWindow = 10 * time.Minute
	// maxRefusers bounds the addresses counted apart; the rest are counted
	// together, so a crowd cannot fill the log either.
	maxRefusers = 64

	knownKey       = "internal.signin_addresses"
	maxKnownPeople = 32
	maxKnownAddrs  = 32
	// maxUnwritten bounds what a standby, whose database is read only, keeps
	// for the day it takes over.
	maxUnwritten = 200
)

// journal is where sign-ins are written; *store.Store is one.
type journal interface {
	AppendAudit(ctx context.Context, e store.AuditEntry) (store.AuditEntry, error)
	Setting(ctx context.Context, key string) ([]byte, error)
	SetSetting(ctx context.Context, key string, value []byte) error
}

// door is the hub of the moment.
type door struct {
	log     journal
	alert   func(alert.Alert)
	standby bool
}

type refusalKey struct{ action, group, userID string }

type refusal struct {
	written time.Time // when the last entry of this key was written
	count   int       // refusals since
	latest  api.SignInEvent
}

// signIns writes down what happens at the door. It outlives the nodes, so that
// a rebuilt one does not start counting again.
type signIns struct {
	now     func() time.Time
	journal *slog.Logger

	mu        sync.Mutex
	refused   map[refusalKey]*refusal
	unwritten []store.AuditEntry

	knownMu sync.Mutex // orders reading and writing the known addresses
	groups  map[string]bool
}

func newSignIns(now func() time.Time, log *slog.Logger) *signIns {
	return &signIns{now: now, journal: log, refused: map[refusalKey]*refusal{}}
}

// addressGroup is what counts as one address: an IPv6 /64 is one client's.
func addressGroup(a netip.Addr) string {
	a = a.Unmap().WithZone("")
	if a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.String()
		}
	}
	if !a.IsValid() {
		return "unknown"
	}
	return a.String()
}

// record takes one event.
func (s *signIns) record(ctx context.Context, d door, e api.SignInEvent) {
	// A client that hangs up must not keep itself out of the log.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	switch e.Kind {
	case api.SignInRefused, api.SignInStepUpRefused:
		s.refuse(ctx, d, e)
		return
	case api.SignInSetup:
		s.learn(ctx, d, e)
	case api.SignInAccepted:
		if s.learn(ctx, d, e) && e.Role == auth.RoleOwner {
			d.alert(alert.Alert{Severity: alert.Warning, Key: "signin " + e.UserID + " " + addressGroup(e.Address),
				Title: "Owner signed in from a new address", Body: e.Name + " signed in from " + e.Address.String() + "."})
		}
	case api.SignInRecovery:
		// Each use is its own alert: a second one must not be merged away.
		d.alert(criticalAlert("recovery "+e.UserID+" "+strconv.FormatInt(s.now().UnixNano(), 10), "Recovery code was used",
			"A new passkey was registered for "+e.Name+" with a recovery code, from "+e.Address.String()+
				". If it was not you, lock the hub now."))
	}
	s.write(ctx, d, entry(e, ""))
}

// entry is the audit line of e; extra is added to its detail.
func entry(e api.SignInEvent, extra string) store.AuditEntry {
	out := store.AuditEntry{ActorType: store.ActorUser, Actor: e.Name, Action: e.Kind, Target: e.UserID,
		Detail: "address " + e.Address.String()}
	if out.Actor == "" {
		out.Actor = "unknown"
	}
	if e.Reason != "" {
		out.Detail += "; reason " + e.Reason
	}
	out.Detail += extra
	return out
}

// refuse writes the first refusal of a key at once and counts the ones that
// follow within the window into the next entry.
func (s *signIns) refuse(ctx context.Context, d door, e api.SignInEvent) {
	key := refusalKey{e.Kind, addressGroup(e.Address), e.UserID}
	now := s.now()
	s.mu.Lock()
	r := s.refused[key]
	if r == nil {
		if len(s.refused) >= maxRefusers {
			for k, old := range s.refused {
				if old.count == 0 && now.Sub(old.written) >= refusalWindow {
					delete(s.refused, k)
				}
			}
		}
		if len(s.refused) >= maxRefusers {
			key = refusalKey{action: e.Kind, group: "others"}
			r = s.refused[key]
		}
		if r == nil {
			r = &refusal{}
			s.refused[key] = r
		}
	}
	r.count++
	r.latest = e
	out, due := s.due(key, r, now)
	s.mu.Unlock()
	if due {
		s.write(ctx, d, out)
	}
}

// due makes the entry of r when its window allows one. The caller holds s.mu.
func (s *signIns) due(key refusalKey, r *refusal, now time.Time) (store.AuditEntry, bool) {
	if r.count == 0 || !r.written.IsZero() && now.Sub(r.written) < refusalWindow {
		return store.AuditEntry{}, false
	}
	e, extra := r.latest, "; count "+strconv.Itoa(r.count)
	if key.group == "others" {
		extra += "; several addresses, this is the latest"
	}
	r.written, r.count = now, 0
	return entry(e, extra), true
}

// flush writes the counts whose window has closed and forgets quiet keys.
func (s *signIns) flush(ctx context.Context, d door) {
	now := s.now()
	var out []store.AuditEntry
	s.mu.Lock()
	for k, r := range s.refused {
		if e, due := s.due(k, r, now); due {
			out = append(out, e)
		} else if r.count == 0 && now.Sub(r.written) >= refusalWindow {
			delete(s.refused, k)
		}
	}
	s.mu.Unlock()
	for _, e := range out {
		s.write(ctx, d, e)
	}
}

func (s *signIns) write(ctx context.Context, d door, e store.AuditEntry) {
	if !d.standby {
		if _, err := d.log.AppendAudit(ctx, e); err != nil {
			s.journal.Error("record sign-in", "action", e.Action, "error", err)
		}
		return
	}
	s.journal.Info("sign-in on a standby", "action", e.Action, "actor", e.Actor, "detail", e.Detail)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.unwritten) >= maxUnwritten {
		s.unwritten = s.unwritten[1:]
	}
	e.Detail += "; on the standby at " + s.now().UTC().Format(time.RFC3339)
	s.unwritten = append(s.unwritten, e)
}

// promoted writes what was kept while the database could not be written.
func (s *signIns) promoted(ctx context.Context, d door) {
	s.mu.Lock()
	kept := s.unwritten
	s.unwritten = nil
	s.mu.Unlock()
	for _, e := range kept {
		s.write(ctx, d, e)
	}
}

type knownPerson struct {
	User      string   `json:"user"`
	Addresses []string `json:"addresses"` // least recently used first
}

// learn remembers the address e came from and reports whether it was new for
// that person. Both lists forget the least recently used.
func (s *signIns) learn(ctx context.Context, d door, e api.SignInEvent) bool {
	if e.UserID == "" || !e.Address.IsValid() {
		return false
	}
	s.knownMu.Lock()
	defer s.knownMu.Unlock()
	people, err := s.people(ctx, d)
	if err != nil {
		s.journal.Warn("read known sign-in addresses", "error", err)
		return true // better told twice than never
	}
	p := knownPerson{User: e.UserID}
	if i := slices.IndexFunc(people, func(k knownPerson) bool { return k.User == e.UserID }); i >= 0 {
		p = people[i]
		people = slices.Delete(people, i, i+1)
	}
	group := addressGroup(e.Address)
	i := slices.Index(p.Addresses, group)
	if i >= 0 {
		p.Addresses = slices.Delete(p.Addresses, i, i+1)
	}
	p.Addresses = append(p.Addresses, group)
	p.Addresses = p.Addresses[max(0, len(p.Addresses)-maxKnownAddrs):]
	people = append(people, p)
	people = people[max(0, len(people)-maxKnownPeople):]
	s.remember(people)
	if !d.standby {
		raw, err := json.Marshal(people)
		if err == nil {
			err = d.log.SetSetting(ctx, knownKey, raw)
		}
		if err != nil {
			s.journal.Warn("keep known sign-in addresses", "error", err)
		}
	}
	return i < 0
}

func (s *signIns) people(ctx context.Context, d door) ([]knownPerson, error) {
	raw, err := d.log.Setting(ctx, knownKey)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var people []knownPerson
	if json.Unmarshal(raw, &people) != nil {
		return nil, nil
	}
	return people, nil
}

// remember keeps the addresses at hand for the limiter. The caller holds
// s.knownMu.
func (s *signIns) remember(people []knownPerson) {
	groups := map[string]bool{}
	for _, p := range people {
		for _, a := range p.Addresses {
			groups[a] = true
		}
	}
	s.groups = groups
}

// load reads the known addresses when a node starts.
func (s *signIns) load(ctx context.Context, d door) {
	s.knownMu.Lock()
	defer s.knownMu.Unlock()
	people, err := s.people(ctx, d)
	if err != nil {
		s.journal.Warn("read known sign-in addresses", "error", err)
		return
	}
	// A standby learns in memory only; its copy must not make it forget.
	if len(people) > 0 {
		s.remember(people)
	}
}

// known reports whether somebody has signed in from address.
func (s *signIns) known(address string) bool {
	s.knownMu.Lock()
	defer s.knownMu.Unlock()
	return s.groups[address]
}

// nodeSignIns is signIns as one node's API sees it.
type nodeSignIns struct{ n *node }

func (v nodeSignIns) SignIn(ctx context.Context, e api.SignInEvent) {
	v.n.app.signIns.record(ctx, v.n.door(), e)
}

func (n *node) door() door {
	return door{log: n.store, alert: n.alert, standby: n.standby}
}
