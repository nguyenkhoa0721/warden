package detect

import (
	"slices"
	"sync"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/core"
)

const (
	// Window is how long separate signals count as belonging together.
	Window = 30 * time.Minute

	failuresBeforeSuccess = 5
	maxTrackedSources     = 10000
	maxTrackedWorkloads   = 10000
	maxClockSkew          = 5 * time.Minute
)

// state is what rules remember between events. Both maps are bounded and their
// entries expire after Window.
type state struct {
	failures *lru[[]attempt] // server and source IP
	miners   *lru[map[string]time.Time]
}

// attempt is one failed login. notice marks a line without a method, which may
// turn out to be the first half of an attempt that has one.
type attempt struct {
	at         time.Time
	user, port string
	notice     bool
}

// countAttempt adds a failed login line. sshd writes two for one password tried
// on an unknown user, "Invalid user" and then "Failed password", on the same
// connection; a key tried on an unknown user leaves only the first.
func countAttempt(list []attempt, in *Input) []attempt {
	next := attempt{in.At, in.attr(core.AttrUser), in.attr(core.AttrPort), in.attr(core.AttrMethod) == ""}
	for i, a := range list {
		if a.user != next.user || a.port != next.port {
			continue
		}
		if next.notice && next.port != "" {
			return list
		}
		if !next.notice && a.notice {
			list = slices.Clone(list)
			list[i] = next
			return list
		}
	}
	list = append(list, next)
	if len(list) > failuresBeforeSuccess {
		list = list[1:]
	}
	return list
}

// Engine runs the rules over events. It is safe for concurrent use.
type Engine struct {
	mu    sync.Mutex
	now   func() time.Time
	rules []Rule
	state state
}

// NewEngine returns an engine with the built-in rules.
func NewEngine(now func() time.Time) *Engine {
	return &Engine{
		now:   now,
		rules: Rules(),
		state: state{
			failures: newLRU[[]attempt](maxTrackedSources),
			miners:   newLRU[map[string]time.Time](maxTrackedWorkloads),
		},
	}
}

// Process returns what the rules find in one event from a server. The caller
// drops redelivered events first: a repeated failed login counts again.
func (e *Engine) Process(serverID string, event *wardenv1.Event, ctx Context) []Finding {
	if event == nil || event.GetKind() == "" || serverID == "" {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.now()
	at := now
	// A server's clock may be wrong or lying; the past is kept, because events
	// are replayed after an outage, but the future is not.
	if event.GetAt() != nil {
		if t := event.GetAt().AsTime(); t.Before(now.Add(maxClockSkew)) {
			at = t
		}
	}
	in := &Input{ServerID: serverID, Event: event, At: at, Context: ctx, state: &e.state}

	summary := suppressed(event) > 0
	out := e.judge(in, summary)
	// What a summary still names is judged like any event, so that noise does
	// not hide a change that matters.
	seen := map[string]bool{}
	for _, h := range hidden(event) {
		if !summary {
			break
		}
		for _, f := range e.judge(&Input{ServerID: serverID, Event: h, At: at, Context: ctx, state: &e.state}, false) {
			if key := f.RuleID + "\x00" + f.Subject; !seen[key] {
				seen[key], out = true, append(out, f)
			}
		}
	}
	if !summary {
		e.remember(in)
	}
	return out
}

// remember records what later events are judged against.
func (e *Engine) remember(in *Input) {
	ip, ok := in.sourceIP()
	if !ok {
		return
	}
	key := in.ServerID + "\x00" + ip.String()
	switch {
	case in.is(core.EventLoginFailed):
		list, _ := e.state.failures.get(key)
		e.state.failures.put(key, countAttempt(list, in))
	case in.is(core.EventLoginSucceeded) && Teaches(in.Event):
		e.state.failures.delete(key)
	}
}

func severityScore(s wardenv1.Severity) int {
	switch s {
	case critical:
		return 80
	case high:
		return 40
	default:
		return 10
	}
}

// judge runs the rules that see this kind of event. The caller holds e.mu.
func (e *Engine) judge(in *Input, summary bool) []Finding {
	var out []Finding
	serverID, at, ctx := in.ServerID, in.At, in.Context
	for _, r := range e.rules {
		if r.Volume != summary {
			continue
		}
		f, ok := r.Match(in)
		if !ok {
			continue
		}
		f.RuleID, f.ServerID, f.At, f.EventID = r.ID, serverID, at, in.Event.GetId()
		if f.About != "" {
			f.ServerID = f.About
		}
		if f.Severity == wardenv1.Severity_SEVERITY_UNSPECIFIED {
			f.Severity = r.Severity
		}
		if f.Score == 0 {
			f.Score = severityScore(f.Severity)
		}
		if r.Maintainable && ctx.Maintenance(serverID, at) {
			f.Severity, f.Score = low, severityScore(low)
		}
		out = append(out, f)
	}
	return out
}
