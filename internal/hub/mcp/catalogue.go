package mcp

import (
	"context"
	"slices"
	"time"

	"warden/internal/hub/ops"
)

const maxPoints = 120

func buildCatalogue() []*tool {
	listServers := read("list_servers", "List servers with status, addresses and current load.",
		func(ctx context.Context, o Ops, a ops.Actor, in args) (any, error) {
			list, err := o.Servers(ctx, a)
			if err != nil {
				return nil, err
			}
			return slice(list, in)
		}, limit, cursor)
	listServers.keep = []string{"items.name"}

	health := read("get_server_health", "One server: status, load, agent modules, host and listening ports.",
		func(ctx context.Context, o Ops, a ops.Actor, in args) (any, error) {
			return o.Server(ctx, a, in.str("server_id"))
		}, serverID)
	health.keep = []string{"name"}

	processes := read("list_processes", "Busiest processes and the containers of one server.",
		func(ctx context.Context, o Ops, a ops.Actor, in args) (any, error) {
			processes, err := o.Processes(ctx, a, in.str("server_id"))
			if err != nil {
				return nil, err
			}
			containers, err := o.Containers(ctx, a, in.str("server_id"))
			if err != nil {
				return nil, err
			}
			p, err := slice(processes, in)
			if err != nil {
				return nil, err
			}
			c, err := slice(containers, in)
			if err != nil {
				return nil, err
			}
			next := p.NextCursor
			if next == "" {
				next = c.NextCursor
			}
			// The container fields all come from the server.
			rows := []map[string]any{}
			for _, x := range c.Items {
				u := map[string]any{"id": x.ID, "status": x.Status, "workload": x.Workload}
				for k, v := range x.Untrusted {
					u[k] = v
				}
				rows = append(rows, map[string]any{"cpu_percent": x.CPUPercent, "memory_bytes": x.MemoryBytes,
					"restarts": x.Restarts, "frozen": x.Frozen, "untrusted": u})
			}
			out := map[string]any{"processes": p.Items, "containers": rows}
			if next != "" {
				out["next_cursor"] = next
			}
			return out, nil
		}, serverID, limit, cursor)

	explain := read("explain_connection", "Why a source can or cannot reach a server on a port.",
		func(ctx context.Context, o Ops, a ops.Actor, in args) (any, error) {
			return o.Explain(ctx, a, in.str("from"), in.str("to"), uint16(in.num("port", 0)))
		}, str("from", "Source server ID or IP address.", 64).need(), str("to", "Target server ID.", 64).need().matching(idPattern),
		integer("port", "TCP or UDP port.", 1, 65535).need()).wholeFleet()

	firewall := read("get_firewall_policy", "The firewall rule table, the protected rules and how each server follows them.",
		func(ctx context.Context, o Ops, a ops.Actor, _ args) (any, error) { return o.Firewall(ctx, a) }).wholeFleet()
	firewall.keep = []string{"rules.name", "protected.name"}

	all := []*tool{
		listServers, health,
		read("query_metrics", "CPU, memory, disk, network and load of one server over the last hours, with the changes in that time.",
			queryMetrics, serverID, integer("hours", "Span, default 1.", 1, 720)),
		read("list_incidents", "Incidents, newest first.",
			func(ctx context.Context, o Ops, a ops.Actor, in args) (any, error) {
				f := ops.IncidentFilter{ServerID: in.str("server_id"), Severity: in.str("severity")}
				if v := in.str("status"); v != "" {
					f.Statuses = []string{v}
				}
				return o.Incidents(ctx, a, f, page(in))
			}, anyServer, str("status", "Only this status.", 10).oneOf("open", "closed"),
			str("severity", "Only this severity.", 10).oneOf("low", "high", "critical"), limit, cursor),
		read("get_incident", "One incident with its timeline, oldest first.",
			func(ctx context.Context, o Ops, a ops.Actor, in args) (any, error) {
				d, err := o.Incident(ctx, a, in.str("incident_id"))
				if err != nil {
					return nil, err
				}
				timeline, err := slice(d.Timeline, in)
				if err != nil {
					return nil, err
				}
				out := map[string]any{"incident": d.Incident, "timeline": timeline.Items}
				if timeline.NextCursor != "" {
					out["next_cursor"] = timeline.NextCursor
				}
				return out, nil
			}, incidentID, limit, cursor),
		events("list_logins", "Login attempts on one server, newest first.", Ops.Logins),
		events("list_file_changes", "Changes to watched files on one server, newest first.", Ops.Files),
		processes,
		events("list_scheduled_jobs", "Scheduled jobs seen on one server.", Ops.Jobs),
		firewall, explain,
		read("list_bans", "Blocked source addresses.",
			func(ctx context.Context, o Ops, a ops.Actor, in args) (any, error) {
				list, err := o.Bans(ctx, a, page(in))
				if err != nil {
					return nil, err
				}
				// A ban raised by a server outside the scope would name it.
				list.Items = slices.DeleteFunc(list.Items, func(b ops.Ban) bool { return inScope(a, b.ServerID) != nil })
				return list, nil
			}, limit, cursor),
		read("get_security_posture", "Weaknesses in the protection itself, with how to fix them.",
			func(ctx context.Context, o Ops, a ops.Actor, _ args) (any, error) { return o.Readiness(ctx, a) }).wholeFleet(),
		read("list_changes", "What changed before a moment: deploys, packages, firewall, files, logins. Precedence is not proof of cause.",
			func(ctx context.Context, o Ops, a ops.Actor, in args) (any, error) {
				q := ops.ChangeQuery{ServerID: in.str("server_id"), IncidentID: in.str("incident_id"),
					Window: time.Duration(in.num("minutes", 60)) * time.Minute}
				if v := in.str("before"); v != "" {
					t, err := time.Parse(time.RFC3339, v)
					if err != nil {
						return nil, badArg("before must be an RFC 3339 time")
					}
					q.Before = t
				}
				list, err := o.Changes(ctx, a, q)
				if err != nil {
					return nil, err
				}
				// Changes of no server may name servers outside the scope.
				if len(a.ServerIDs) > 0 {
					list = slices.DeleteFunc(list, func(c ops.Change) bool { return c.ServerID == "" || inScope(a, c.ServerID) != nil })
				}
				return slice(list, in)
			}, anyServer, str("incident_id", "Show what preceded this incident, most relevant first.", 64).matching(idPattern),
			str("before", "End of the window, RFC 3339. Default now.", 40), integer("minutes", "Window length, default 60.", 1, 43200),
			limit, cursor),
		read("list_firewall_suggestions", "Rules suggested from observed traffic.",
			func(ctx context.Context, o Ops, a ops.Actor, in args) (any, error) {
				list, err := o.Suggestions(ctx, a)
				if err != nil {
					return nil, err
				}
				return slice(list, in)
			}, limit, cursor).wholeFleet(),
		read("simulate_firewall_change", "Dry run of a rule table against observed traffic. Changes nothing.",
			func(ctx context.Context, o Ops, a ops.Actor, in args) (any, error) {
				return o.Preview(ctx, a, ruleArg(in), nil, "")
			}, rules).wholeFleet(),

		propose("propose_firewall_change", "Propose applying a firewall rule table.", "firewall.apply",
			[]string{"rules", "server_ids", "mode"}, rules,
			str("server_ids", "Servers to apply to; omit for the hub's default.", 64).list(100),
			str("mode", "Set these servers to observe or enforce; omit to keep.", 10).oneOf("observe", "enforce")),
		propose("propose_kill_process", "Propose killing one process.", "process.kill", []string{"server_id", "pid", "start_ticks"},
			serverID, integer("pid", "From list_processes.", 2, 1<<31-1).need(),
			str("start_ticks", "start_ticks from list_processes.", 20).need().matching(`^[1-9][0-9]*$`)),
		propose("propose_unfreeze", "Propose resuming a frozen workload.", "workload.unfreeze",
			[]string{"server_id", "workload"}, serverID, workload),
		propose("propose_restart_service", "Propose restarting a systemd unit.", "unit.restart", []string{"server_id", "unit"},
			serverID, str("unit", `Unit name ending in ".service" or ".scope".`, 210).need()),
		propose("propose_remove_ssh_key", "Propose removing an SSH key. The server refuses to remove root's last key.",
			"ssh_key.remove", []string{"server_id", "user", "fingerprint"}, serverID,
			str("user", "Account the key logs in to.", 32).need().matching(`^[a-z_][a-z0-9_-]*$`),
			str("fingerprint", "Fingerprint of the key, as SHA256:...", 50).need().matching(`^SHA256:[A-Za-z0-9+/]{43}$`)),
		propose("propose_remove_job", "Propose removing a scheduled job. Its file moves into quarantine.", "job.remove",
			[]string{"server_id", "path", "sha256"}, serverID,
			str("path", "path of the job, as list_scheduled_jobs gives it.", 512).need(),
			str("sha256", "sha256 of the job, as list_scheduled_jobs gives it.", 64).need().matching(`^[a-f0-9]{64}$`)),
		propose("propose_update_packages", "Propose installing pending security updates. Services may restart.",
			"packages.update", []string{"server_ids", "packages"},
			str("server_ids", "Servers to update.", 64).need().list(100),
			str("packages", "Only these packages; omit for every pending security update.", 101).list(100)),
		propose("propose_isolate_server", "Propose cutting servers off from the network, keeping the hub and admin addresses.",
			"server.isolate", []string{"server_ids"}, str("server_ids", "Servers to isolate.", 64).need().list(100)),

		act("ban_ip_temporarily", "Block one IP address on every enforcing server, for at most 24 hours. 20 per hour.", true,
			func(ctx context.Context, o Ops, a ops.Actor, in args) (any, error) {
				return o.BanTemporarily(ctx, a, in.str("ip"), in.str("reason"), time.Duration(in.num("minutes", 60))*time.Minute)
			}, str("ip", "A single address, not a range.", 45).need(), reason, integer("minutes", "Duration, default 60.", 1, 1440)),
		act("freeze_workload", "Pause a container or unit. Only while the server has an open incident of 100 points or more. 3 per hour.", true,
			func(ctx context.Context, o Ops, a ops.Actor, in args) (any, error) {
				id, err := o.FreezeWorkload(ctx, a, in.str("server_id"), in.str("workload"), in.str("reason"))
				return map[string]any{"operation_id": id}, err
			}, serverID, workload, reason),
		act("acknowledge_incident", "Mark an incident as seen. It stays open with the same severity.", false,
			func(ctx context.Context, o Ops, a ops.Actor, in args) (any, error) {
				err := o.AcknowledgeIncident(ctx, a, in.str("incident_id"), in.str("note"))
				return map[string]any{"incident_id": in.str("incident_id")}, err
			}, incidentID, str("note", "What was looked at.", 500)),
		act("run_check", "Run a built-in read-only check on a server.", false,
			func(ctx context.Context, o Ops, a ops.Actor, in args) (any, error) {
				id, err := o.RunCheck(ctx, a, in.str("server_id"), in.str("check"))
				return map[string]any{"operation_id": id}, err
			}, serverID, str("check", "What to look at.", 40).need().
				oneOf("package_integrity", "file_integrity", "sshd_config", "pending_updates", "docker_exposure", "listening_ports")),
	}
	for _, t := range all {
		// A decimal string the hub formats, needed to name a process.
		if t.name == "list_processes" {
			t.keep = []string{"processes.start_ticks"}
		}
		if t.name == "acknowledge_incident" {
			t.idempotent = true
		}
	}
	return all
}

func queryMetrics(ctx context.Context, o Ops, a ops.Actor, in args) (any, error) {
	m, err := o.ServerMetrics(ctx, a, in.str("server_id"), time.Duration(in.num("hours", 1))*time.Hour)
	if err != nil {
		return nil, err
	}
	// Thin the series to what fits a context window, keeping the newest point.
	if n := len(m.At); n > maxPoints {
		step := (n + maxPoints - 1) / maxPoints
		var keep []int
		for i := n - 1; i >= 0; i -= step {
			keep = append(keep, i)
		}
		slices.Reverse(keep)
		at := make([]time.Time, len(keep))
		series := map[string][]*float64{}
		for name, values := range m.Series {
			for j, i := range keep {
				at[j] = m.At[i]
				if i < len(values) {
					series[name] = append(series[name], values[i])
				}
			}
		}
		m.At, m.Series, m.ResolutionSeconds = at, series, m.ResolutionSeconds*step
	}
	if len(m.Changes) > maxLimit {
		m.Changes = m.Changes[:maxLimit]
	}
	return m, nil
}

// catalogue is every tool, in the three levels of the spec. It is read only.
var catalogue = buildCatalogue()
