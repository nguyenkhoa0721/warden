package gateway

import (
	"context"
	"strconv"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/store"
)

const (
	// defaultEventsPerDay keeps one server, however loud, from filling the
	// hub's disk. A tenth more is kept for what is severe, so that noise does
	// not hide it.
	defaultEventsPerDay = 20000
	eventsLimitKind     = "events.limit_reached"
)

// dayCount is what one server has had stored today.
type dayCount struct {
	day  int64
	n    int
	told bool
}

// withinDay drops what a server has sent beyond its allowance for the day, and
// says so once. The caller holds g.detectMu.
func (g *Gateway) withinDay(ctx context.Context, serverID string, rows []store.Event) []store.Event {
	limit := g.cfg.MaxEventsPerDay
	if limit <= 0 {
		limit = defaultEventsPerDay
	}
	start := g.now().UTC().Truncate(24 * time.Hour)
	c := g.daily[serverID]
	if c == nil || c.day != start.Unix() {
		// Counted once, so that a restart does not start the day over.
		n, err := g.store.CountEventsSince(ctx, serverID, start)
		if err != nil {
			g.log.Error("count events", "server_id", serverID, "error", err)
		}
		c = &dayCount{day: start.Unix(), n: n}
		g.daily[serverID] = c
	}
	out := rows[:0]
	dropped := false
	for _, r := range rows {
		allowed := limit
		if r.Severity >= wardenv1.Severity_SEVERITY_HIGH {
			allowed += max(limit/10, 1)
		}
		if c.n >= allowed {
			dropped = true
			continue
		}
		c.n++
		out = append(out, r)
	}
	if dropped && !c.told {
		c.told = true
		note := "Server sent too many events: until the end of the day (UTC), most new events are dropped"
		id := EventID(serverID, "limit "+strconv.FormatInt(c.day, 10))
		if _, err := g.store.InsertEvents(ctx, []store.Event{{ID: id, At: g.now(), ReceivedAt: g.now(), ServerID: serverID,
			Kind: eventsLimitKind, Severity: wardenv1.Severity_SEVERITY_HIGH, Title: note}}); err != nil {
			g.log.Error("record event limit", "server_id", serverID, "error", err)
		}
		g.notify(ctx, Notification{Kind: "events_limit", Severity: wardenv1.Severity_SEVERITY_HIGH, ServerID: serverID, Title: note})
	}
	return out
}
