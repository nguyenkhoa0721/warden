package detect

import (
	"cmp"
	"fmt"
	"slices"
	"time"
)

// Snapshot is what the readiness checks (SPEC 13.7) look at. A zero time means
// it never happened, or nobody told Warden.
type Snapshot struct {
	Groups       []AppGroup
	Databases    []Database
	Coolify      *Coolify // nil when there is none
	Certificates []Certificate
}

// Node is a server of a group.
type Node struct {
	ServerID, Provider string
	Online             bool
}

// AppGroup is a group of web or app servers.
type AppGroup struct {
	ID, Name        string
	Servers         []Node
	HasLoadBalancer bool // one that checks health
}

// Database is one database with its replicas and backups.
type Database struct {
	ID, Name        string
	PrimaryServerID string
	Replicas        []Replica
	LastBackupAt    time.Time
	LastRestoreAt   time.Time // last successful test restore
	BackupCopies    int
	BackupLocations int
	OffProviderCopy bool
}

// Replica is a standby copy of a database.
type Replica struct {
	ServerID string
	Lag      time.Duration
}

// Coolify is the deploy server.
type Coolify struct {
	Alive        bool
	LastBackupAt time.Time
}

// Certificate is a TLS certificate seen from outside.
type Certificate struct {
	Domain    string
	ExpiresAt time.Time
}

// Item is one result, shaped as GET /readiness returns it.
type Item struct {
	ID     string `json:"id"`
	Level  string `json:"level"` // "ok", "warning" or "danger"
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Fix    string `json:"fix"`
}

const (
	backupMaxAge      = 26 * time.Hour
	restoreMaxAge     = 30 * 24 * time.Hour
	certificateMargin = 14 * 24 * time.Hour
	replicaMaxLag     = time.Minute
)

// Readiness reports single points of failure and stale safety nets. Every
// subject gets either its problems or one "ok" item.
func Readiness(s Snapshot, now time.Time) []Item {
	var out []Item
	var problems int
	add := func(id, level, title, detail, fix string) {
		out = append(out, Item{id, level, title, detail, fix})
		problems++
	}
	check := func(id, title string, run func()) {
		before := problems
		run()
		if problems == before {
			out = append(out, Item{ID: id, Level: "ok", Title: title})
		}
	}
	stale := func(t time.Time, age time.Duration) bool { return t.IsZero() || now.Sub(t) > age }

	for _, g := range s.Groups {
		id := "group:" + g.ID
		check(id, "Group "+quote(g.Name)+" has no single point of failure", func() {
			providers, online := map[string]bool{}, 0
			for _, n := range g.Servers {
				providers[n.Provider] = true
				if n.Online {
					online++
				}
			}
			if len(g.Servers) < 2 {
				add(id+":single", "warning", "Group "+quote(g.Name)+" has only one server", "If this server dies, the app stops.", "Add at least one more server and a load balancer with health checks.")
				return
			}
			if online < 2 {
				add(id+":offline", "danger", "Group "+quote(g.Name)+" has no spare server left", fmt.Sprintf("Only %d of %d servers are connected.", online, len(g.Servers)), "Bring the offline servers back.")
			}
			if len(providers) == 1 && !providers[""] {
				add(id+":provider", "warning", "Group "+quote(g.Name)+" runs on one provider", "If that provider has an outage, the whole group stops.", "Place one server with another provider if possible.")
			}
			if !g.HasLoadBalancer {
				add(id+":balancer", "warning", "Group "+quote(g.Name)+" has no load balancer with health checks", "Traffic still reaches dead servers.", "Put a load balancer with health checks in front of the group.")
			}
		})
	}
	for _, d := range s.Databases {
		id, name := "database:"+d.ID, "Database "+quote(d.Name)
		check(id, name+" has a replica and a recent backup", func() {
			separate := slices.ContainsFunc(d.Replicas, func(r Replica) bool { return r.ServerID != d.PrimaryServerID })
			if !separate {
				add(id+":replica", "warning", name+" has no replica on another machine", "If the main machine dies, the database stops.", "Set up a replica on another server.")
			}
			for _, r := range d.Replicas {
				if r.Lag > replicaMaxLag {
					add(id+":lag:"+r.ServerID, "warning", name+" has a lagging replica", fmt.Sprintf("Lag %s.", r.Lag.Round(time.Second)), "Check the network and the load on the replica.")
				}
			}
			if stale(d.LastBackupAt, backupMaxAge) {
				add(id+":backup", "danger", name+" has had no new backup for over 26 hours", when(d.LastBackupAt), "Check the backup job.")
			}
			if stale(d.LastRestoreAt, restoreMaxAge) {
				add(id+":restore", "warning", name+" has not tested a restore in 30 days", when(d.LastRestoreAt), "Test-restore a backup.")
			}
			if d.BackupCopies < 3 || d.BackupLocations < 2 || !d.OffProviderCopy {
				add(id+":copies", "warning", name+" does not have enough backup copies", "Need 3 copies in 2 places, 1 of them with another provider.", "Send more backup copies off site.")
			}
		})
	}
	if c := s.Coolify; c != nil {
		check("coolify", "Coolify is running and has a recent backup", func() {
			if !c.Alive {
				add("coolify:down", "danger", "Coolify does not respond", "Deployed apps keep running but cannot be deployed.", "Check the Coolify server.")
			}
			if stale(c.LastBackupAt, backupMaxAge) {
				add("coolify:backup", "warning", "Coolify's configuration and SSH keys have not been backed up recently", when(c.LastBackupAt), "Turn on Coolify backups to a place off this machine.")
			}
		})
	}
	for _, c := range s.Certificates {
		id, name := "certificate:"+c.Domain, "Certificate "+quote(c.Domain)
		check(id, name+" is valid", func() {
			switch left := c.ExpiresAt.Sub(now); {
			case left <= 0:
				add(id+":expired", "danger", name+" has expired", when(c.ExpiresAt), "Renew the certificate now.")
			case left < certificateMargin:
				add(id+":expiring", "warning", name+" expires in under 14 days", when(c.ExpiresAt), "Check automatic SSL renewal.")
			}
		})
	}
	rank := map[string]int{"danger": 0, "warning": 1, "ok": 2}
	slices.SortStableFunc(out, func(a, b Item) int {
		return cmp.Or(cmp.Compare(rank[a.Level], rank[b.Level]), cmp.Compare(a.ID, b.ID))
	})
	return out
}

func when(t time.Time) string {
	if t.IsZero() {
		return "Nothing recorded yet."
	}
	return "Most recent: " + t.UTC().Format("2006-01-02 15:04 MST") + "."
}
