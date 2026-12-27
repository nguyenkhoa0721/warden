package gateway

import (
	"context"
	"maps"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/store"
)

const (
	// A report counts for this long, and so does a server's last word when
	// the fleet "seen lately" is counted.
	termVoteLife = 5 * time.Minute
	// maxTermJump bounds how far one takeover can be ahead: each adds one, so
	// more is nonsense that would poison every term after it.
	maxTermJump = 16
	// minTermFleet is the smallest fleet whose word can silence a hub: with
	// fewer, one bad server is half of it or all of it.
	minTermFleet = 3
)

type termVote struct {
	at   time.Time
	term uint64
}

// higherTerm notices that another hub has taken over. One agent's word is never
// enough to silence this hub: most of the servers heard from lately must say
// so, and in a small fleet only a person decides. A hub left active by mistake
// is refused by every agent that has accepted the newer term.
func (g *Gateway) higherTerm(ctx context.Context, serverID string, seen uint64) {
	term, standby, err := g.Leadership(ctx)
	if err != nil || standby || seen <= term || seen-term > maxTermJump {
		return
	}
	now := g.now()
	g.notify(ctx, Notification{Kind: "term", Severity: wardenv1.Severity_SEVERITY_CRITICAL, ServerID: serverID,
		Title: "A server reports a higher term than this hub. If another hub has taken over, stop this hub."})
	servers, err := g.store.Servers(ctx)
	if err != nil {
		g.log.Error("read servers", "error", err)
		return
	}
	g.mu.Lock()
	g.terms[serverID] = termVote{now, seen}
	maps.DeleteFunc(g.terms, func(_ string, v termVote) bool { return now.Sub(v.at) >= termVoteLife || v.term <= term })
	lately, votes, agreed := 0, 0, seen
	for _, s := range servers {
		if s.Status == store.ServerPending {
			continue
		}
		v, voted := g.terms[s.ID]
		if voted {
			votes++
			agreed = min(agreed, v.term)
		}
		if voted || now.Sub(s.LastSeenAt) < termVoteLife {
			lately++
		}
	}
	g.mu.Unlock()
	if lately < minTermFleet || votes < 2 || votes <= lately/2 {
		return
	}
	record := g.store.AdvanceTerm
	if g.cfg.Leader != nil {
		record = g.cfg.Leader.Observe
	}
	if err := record(ctx, agreed, "other"); err != nil {
		g.log.Error("step down", "error", err)
	}
	g.audit(ctx, "hub.step_down", "", "most servers follow a newer term")
}
