package detect

import (
	"cmp"
	"slices"
	"time"
)

// Change is one entry of the change timeline.
type Change struct {
	ID         string
	At         time.Time
	Kind       string
	Title      string
	ServerID   string
	ServerName string
	App        string
	Actor      string
}

// Reference is the moment being investigated. Connected holds the servers that
// talk to ServerID.
type Reference struct {
	At        time.Time
	ServerID  string
	App       string
	Connected []string
}

// Relations of a change to the reference. They describe closeness, never cause.
const (
	RelationSameApp    = "same_app"
	RelationSameServer = "same_server"
	RelationConnected  = "connected_server"
	RelationOther      = "other"
)

// RankedChange is a change that happened before the reference.
type RankedChange struct {
	Change
	Relation string
	Before   time.Duration
}

const (
	changeLookback = time.Hour
	maxChanges     = 200
)

// ImportantChanges lists what happened in the hour before ref: the same app
// first, then the same server, then connected servers, each closest in time
// first.
func ImportantChanges(ref Reference, changes []Change) []RankedChange {
	rank := map[string]int{RelationSameApp: 0, RelationSameServer: 1, RelationConnected: 2, RelationOther: 3}
	var out []RankedChange
	for _, c := range changes {
		before := ref.At.Sub(c.At)
		if before < 0 || before > changeLookback {
			continue
		}
		relation := RelationOther
		switch {
		case ref.App != "" && c.App == ref.App:
			relation = RelationSameApp
		case c.ServerID != "" && c.ServerID == ref.ServerID:
			relation = RelationSameServer
		case slices.Contains(ref.Connected, c.ServerID):
			relation = RelationConnected
		}
		out = append(out, RankedChange{c, relation, before})
	}
	slices.SortFunc(out, func(a, b RankedChange) int {
		return cmp.Or(cmp.Compare(rank[a.Relation], rank[b.Relation]), cmp.Compare(a.Before, b.Before), cmp.Compare(a.ID, b.ID))
	})
	return out[:min(len(out), maxChanges)]
}
