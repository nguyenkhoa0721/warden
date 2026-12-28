# Hub HTTP API

Base path `/api/v1`. JSON in and out, `snake_case`, times in RFC 3339 UTC, IDs are opaque strings. Used by the web UI only; AI clients use MCP at `/mcp`.

## Conventions

- Session cookie `__Host-warden`, `HttpOnly; Secure; SameSite=Strict`. Requests other than GET need header `X-Warden: 1` and an `Origin` equal to the hub's own.
- Errors: `{"error": {"code": "not_found", "message": "...", "reason": "..."}}`; `reason` is present only where a page may act on it (see "Reasons"); match it, never the message. Codes: `invalid`, `unauthenticated`, `forbidden`, `not_found`, `conflict`, `rate_limited`, `standby`, `unavailable`, `internal`.
- Lists: `{"items": [...], "next_cursor": "..."}`. Query `limit` (default 50, maximum 200) and `cursor`. `next_cursor` is absent on the last page.
- Roles: `owner` > `operator` > `viewer`. GET needs `viewer`, changes need `operator`, unless noted.
- Fields under `untrusted` were written by servers and may contain anything. Render them as text.

## Approvals

Everything that changes a server and is not automatic goes through the same two calls. The browser never sends a command; it sends an intent, and shows what the hub made of it.

`POST /approvals` with `{"action": "...", "params": {...}, "reason": "..."}` returns:

```json
{
  "id": "apr_1", "action": "firewall.apply", "expires_at": "...",
  "summary": "Open port 5432 on db-1 for app-1",
  "changes": [{"server_id": "srv_1", "server_name": "db-1", "added": ["..."], "removed": ["..."]}],
  "warnings": [{"level": "danger", "text": "...", "reason": "ports_will_close", "server_id": "srv_1"}],
  "assertion_options": {}
}
```

`assertion_options` is a WebAuthn `PublicKeyCredentialRequestOptionsJSON`. `POST /approvals/{id}/complete` with `{"assertion": {}}` returns `{"operation_id": "op_1"}`. `GET /operations/{id}` returns `{"id", "status", "servers": [{"server_id", "server_name", "status", "error"}], "confirm_by"}` with status `running`, `awaiting_confirmation`, `succeeded`, `failed`, `rolled_back`, `partial`.

| Action | Params |
|---|---|
| `firewall.apply` | `{"rules": [Rule], "server_ids": [], "mode": "observe" or "enforce"}`; without `mode` every server keeps the one it has |
| `ban.add_range` | `{"cidr", "reason", "duration_seconds"}`; only ranges `POST /bans` refuses with `ban_needs_approval`, at most /8 (IPv4) or /32 (IPv6), 7 days. Or `{"id"}` to send an existing one again to the servers that miss it |
| `ban.remove_range` | `{"id"}` of such a ban; sent to the servers that still have it |
| `hub.takeover` | `{}`; standby only, owner. Takes a few extra seconds, up to a minute, to fetch the newest copy; a warning says how old the data is if it is not current |
| `hub.lead` | `{"server_ids": []}` (empty: every server that can be); owner. Asks servers that missed a takeover to follow this hub |
| `path.switch` | `{"rule_id", "path"}` |
| `path.close_old` | `{"rule_id"}` |
| `mesh.pair_route` | `{"server_a", "server_b", "route": "auto" or "direct" or "relays", "relay_ids": []}` |
| `relay.set` | `{"server_id", "enabled", "max_mbps"}` |
| `allowlist.set` | `{"entries": [{"cidr", "note"}]}` |
| `workload.unfreeze` | `{"server_id", "workload"}`; approval also pauses automatic freezing on that whole server for 24 hours (incidents are still raised) |
| `process.kill` | `{"server_id", "pid", "start_ticks"}` |
| `unit.restart` | `{"server_id", "unit"}` |
| `server.isolate`, `server.release` | `{"server_ids": []}` |
| `traps.set` | `{"server_id", "enabled"}` |
| `appsec.set` | `{"server_id", "mode": "off" or "log" or "block"}`; web request filtering by CrowdSec AppSec |
| `agent.update` | `{"server_ids": [], "version"}` |
| `terminal.open` | `{"server_id", "user"}`; completing returns `{"terminal_id"}` as well |
| `packages.update` | `{"server_ids": [], "packages": []}`; installs pending security updates, all of them when `packages` is empty. Services may restart |
| `ssh_key.remove` | `{"server_id", "user", "fingerprint"}`; the agent refuses to remove root's last key |
| `job.remove` | `{"server_id", "path", "sha256"}`; the job file moves into the agent's quarantine. Refused when the content no longer has this hash, and for protected jobs |
| `proposal.approve` | `{"proposal_id"}` |
| `hub.takeover` | `{}`; standby only, owner |
| `hub.trust_standby` | `{}`; owner, primary with a peer. One command per server not yet trusting the other hub (at most 100 at a time); the changes show its URL, addresses, CA fingerprint, each command key ID with its class and the SSH CA fingerprint. Refused while peer.json lacks the CA, either key or the SSH CA. A server counts as untrusting again when any of these changes. Offline servers have 24 hours to fetch it |
| `passkey.add` | `{"name", "registration_token", "registration"}` |
| `passkey.remove` | `{"passkey_id"}` |
| `user.add` | `{"name", "role", "registration_token", "registration"}`; completing returns `{"recovery_codes": []}` as well |
| `user.remove` | `{"user_id"}` |
| `user.role` | `{"user_id", "role"}` |

At most 20 approvals of one person may be waiting; further ones are refused with `rate_limited`.

`firewall.apply` and the other rollouts warn with `ports_will_close` when a server starts to block, or loses a rule, while something listens on (or was seen to be used on) a port no rule allows, and with `short_observation` when a server that will block has been watched for less than 24 hours.

The last five change who may approve. `passkey.*` acts on one's own account and needs one's own passkey; `user.*` needs an owner. Both `add` actions first call `POST /passkeys/begin`, create the passkey, and send the result as `registration`.

`GET /operations?status=awaiting_confirmation` lists operations, so every device can show the countdown. `POST /operations/{id}/confirm` keeps a firewall change. `POST /operations/{id}/rollback` undoes it.

## Step-up

These hub-only changes need it: `POST, PATCH, DELETE /ai/clients`, and `PUT /settings` when the body holds a key marked step-up in the settings table (all of `network` and `detect`, every secret and every outbound address), `DELETE /servers/{id}`, `PATCH /servers/{id}` when it confirms addresses, changes `is_controller` or changes membership of a group a rule names, and `PATCH /groups/{id}` when it changes the members of such a group. They answer the first request with 403, code `step_up_required` and `{"step_up": {"id", "assertion_options"}}` beside `error`. The browser asks for the passkey and repeats the identical request with headers `X-Warden-Step-Up: <id>` and `X-Warden-Assertion: <base64url JSON>`.

## Session

Every `begin` returns `{"assertion_options"}` or `{"creation_options"}`, both WebAuthn JSON, and every matching `finish` takes `{"assertion"}` or `{"credential"}`.


| Call | Notes |
|---|---|
| `GET /session` | `{"user": {"id", "name", "role"}, "hub": {"standby", "version", "term"}}` or 401 |
| `GET /setup` | `{"needed": bool}`; public |
| `POST /setup/begin`, `/setup/finish` | First owner. `begin` takes `{"token", "name"}`; `finish` returns `{"recovery_codes": []}` |
| `POST /login/begin`, `/login/finish` | Passkey |
| `POST /login/recovery/begin`, `/login/recovery/finish` | `begin` takes `{"code"}`; allows registering a new passkey and nothing else |
| `POST /logout` | |
| `GET /users` | Owner. `[{"id", "name", "role"}]`. Changes go through an approval |
| `GET /passkeys` | Own passkeys: `[{"id", "name", "created_at", "last_used_at"}]` |
| `POST /passkeys/begin` | `{"name", "role"}`, where `role` is given only for a new user; returns `{"creation_options", "registration_token"}` |

A session ends after an hour without a request or terminal input (an open event stream is not activity) and after 12 hours at most. Removing a passkey, a user or a role ends that person's sessions, terminals and streams; a session that removes a passkey using another one stays.

Attempts are limited per address (IPv6 by /64). Addresses that have signed in before share a reserve that strangers cannot use up; setup and recovery codes are limited per address only.

### Sign-ins in the audit log

| Action | When |
|---|---|
| `auth.setup` | The first owner registered |
| `auth.login` | Signed in |
| `auth.login_refused` | A sign-in, setup code or recovery code was refused. The first from an address is written at once; later ones are counted into at most one entry per address and 10 minutes (`count N`). Beyond 64 addresses the rest are counted together |
| `auth.logout` | Signed out |
| `auth.recovery` | A recovery code was used; also a critical alert |
| `auth.step_up_refused` | A step-up answer was refused; merged like refusals |
| `auth.sessions_revoked` | Sessions of a person were ended |

Entries hold the client address and user name where known, never a code, credential or cookie. An owner signing in from an address not seen for them raises a warning alert. A standby cannot write its database: it logs to its own log and writes the entries when it is promoted.

## Fleet

| Call | Returns |
|---|---|
| `GET /overview` | `{"servers": {"total", "online", "offline", "isolated"}, "open_incidents": [Incident], "pending_proposals": n, "bans_24h": n, "attention": [{"level", "text", "href"}]}` |
| `GET /servers` | `[Server]` |
| `POST /servers` | `{"name", "group_ids": []}` returns `{"server_id", "install_command", "expires_at"}` |
| `GET /servers/{id}`, `PATCH`, `DELETE` | `Server` with `host`, `interfaces`, `modules`, `listening_ports` |
| `GET /servers/{id}/metrics?range=1h,24h,7d,30d` | `{"resolution_seconds", "at": [], "series": {"cpu": [], "memory": [], "disk": [], "net_rx": [], "net_tx": [], "load1": [], "swap": [], "disk_read": [], "disk_write": [], "steal": [], "inodes": []}, "changes": [Change]}` |
| `POST /servers/{id}/checks/{name}` | Runs a read-only check now; returns `{"operation_id"}`. `name` is `pending_updates`, `ssh_keys` or `waf_requests` |
| `GET /servers/{id}/checks/{name}` | The latest run: `{"check", "status": "none" or "running" or "succeeded" or "failed", "operation_id", "collected_at", "error", "findings": [{"level", "title", "detail", "untrusted": {}}]}`. `untrusted` holds `package`, `installed`, `available` for updates; `user`, `type`, `fingerprint`, `comment` for keys; `at`, `rule`, `source_ip`, `events`, `message` for web requests (all strings) |
| `GET /terminal-recordings` | Owner. Recorded terminal sessions, newest first: `{"id", "server_id", "server_name", "login", "actor", "started_at", "size_bytes"}` |
| `GET /terminal-recordings/{id}` | Owner. `{"id", "cast"}`, where `cast` is asciicast v2 text. Each read is written to the audit log |
| `GET /servers/{id}/containers`, `/processes`, `/logins`, `/files`, `/jobs` | Latest state or events |
| `GET, POST /groups`, `PATCH, DELETE /groups/{id}` | `{"id", "name", "server_ids"}` |

Login `result` is `success`, `failure` or `ended` (a session closed).

`swap` and the two `disk_` rates are in bytes and bytes per second; the other series are percentages or load. A `Job` row's `untrusted` also has `sha256` and `path`.

`Server`: `{"id", "name", "status": "online|offline|pending|isolated", "group_ids", "public_ips", "private_ips", "mesh_ip", "os", "agent_version", "last_seen_at", "cpu_percent", "memory_percent", "disk_percent", "firewall_mode", "is_relay", "is_controller", "traps_enabled", "safe_mode", "unconfirmed_ips", "bans_enforced", "not_following", "reenroll_needed"}`; the last two only when set: the agent last accepted an older leadership term and ignores this hub (approve `hub.lead`); `reenroll_needed` adds that it never got this hub's keys (readiness items `not-following`, `cannot-follow`)

Addresses a server reports about itself are not trusted as a firewall source until the hub has seen the server connect from them or a person confirmed them: until then they are in `unconfirmed_ips`. `PATCH /servers/{id}` takes `{"name", "group_ids", "private_network", "is_controller", "confirm_ips": []}`. An address that already belongs to another server is refused and raises an incident.

## Incidents and changes

| Call | Returns |
|---|---|
| `GET /incidents?status=open,closed&severity=&server_id=` | `[Incident]` |
| `GET /incidents/{id}` | `Incident` plus `timeline: [Event]` |
| `POST /incidents/{id}/acknowledge`, `/close`, `/reopen` | Body `{"note"}` |
| `POST /events/{id}/mine` | "That's me": adds the source to what is known |
| `GET /changes?server_id=&before=&minutes=60&incident_id=` | `[Change]`, most relevant first when `incident_id` is given |
| `POST /changes` | `{"text", "server_id"}`; a note |

`Incident`: `{"id", "title", "severity": "low|high|critical", "status", "score", "server_id", "server_name", "opened_at", "updated_at", "suggested_actions": [{"action", "label", "params"}]}`

`Event`: `{"id", "at", "kind", "severity", "server_id", "title", "untrusted": {}}`

`Change`: `{"id", "at", "kind", "title", "server_id", "server_name", "actor", "untrusted": {}}`

## Firewall and connections

| Call | Returns |
|---|---|
| `GET /firewall` | `{"version", "rules": [Rule], "protected": [Rule], "servers": [{"server_id", "mode", "revision", "in_sync", "conflicts": [], "server_list_outdated", "admin_list_outdated"}]}`; `server_list_outdated`: the ruleset in force exempts other server addresses from bans than the fleet has now, until the firewall is applied again (readiness item `server-list-outdated`). `admin_list_outdated`: the same for `network.admin_cidrs`, which reaches firewalls only through an approved `firewall.apply` (item `admin-list-outdated`) |
| `POST /firewall/preview` | `{"rules", "server_ids": [], "mode"}` (the last two as in `firewall.apply`, so that turning blocking on is shown) returns `{"changes", "warnings", "would_block": [{"server_id", "source", "port", "connections", "last_seen_at"}], "observed": [{"server_id", "seconds"}]}` |
| `GET /firewall/versions`, `/firewall/versions/{n}` | History. The first page of the list also has `attempts`: `[{"operation_id", "created_at", "actor", "summary", "status": "rolled_back" or "failed", "undone_by"}]`, at most 20 changes that did not stay; they are not versions to return to |
| `GET /firewall/suggestions` | `[{"id", "rule": Rule, "evidence", "connections", "last_seen_at", "kind": "allow|close|review"}]` |
| `POST /firewall/suggestions/{id}/dismiss` | |
| `GET /firewall/blocked?server_id=` | Recent blocked connections |
| `GET /connections` | `{"nodes": [...], "edges": [{"from", "to", "path", "route", "relay_id", "latency_ms", "status"}]}` |
| `POST /connections/test` | `{"from", "to", "port"}` returns `{"operation_id"}` |
| `GET /connections/explain?from=&to=&port=` | `{"allowed", "steps": [{"text", "ok"}]}` |
| `GET /bans`, `POST /bans`, `DELETE /bans/{id}` | `{"id", "cidr", "reason", "origin", "server_id", "created_at", "expires_at"}` |
| `GET /allowlist` | |

`Rule`: `{"id", "name", "sources": [Endpoint], "targets": [Endpoint], "protocol": "tcp|udp", "ports": "80,443,8000-8010", "path": "ip|wireguard", "locked": bool}`

`Endpoint`: `{"type": "any|server|group|cidr|list", "value": "..."}`. The only lists are `cloudflare` and `admins`.

A rule opens its ports on every server its `targets` (servers and groups) stand for, to every one of its `sources`; each side holds 1 to 32 entries, and `any` stands alone. The hub still reads the earlier `"source"` and `"target"` with a single endpoint. A group a rule uses cannot be deleted.

`POST /bans` refuses a range wider than /24 (IPv4) or /48 (IPv6), private addresses, and bans that would make those in force cover more than 1048576 IPv4 addresses or 4096 IPv6 /48 blocks: agents refuse the same without an approval. A wide or private range goes through the `ban.add_range` approval, and `DELETE /bans/{id}` on one refuses with `ban_needs_approval`: use `ban.remove_range`. In `GET /bans` such a ban also has `approved`, `removing`, `held_by_server_ids` (confirmed it; while removing, not yet confirmed the removal) and `missing_server_ids` (none while removing); it stays listed until every server confirmed the removal or it expired.

### Reasons

| `reason` | On | Meaning |
|---|---|---|
| `no_admin_address` | error, warning | No administrator address is configured (settings, network) |
| `admin_access_lost` | error, warning | An administrator range would lose SSH |
| `controller_address_unknown`, `controller_access_lost` | error, warning | A management server would lose SSH |
| `ssh_port_mismatch`, `no_ruleset` | error, warning | The compiled ruleset does not fit the server |
| `invalid_rule` | error | A rule cannot be compiled |
| `no_hub_address` | error | The hub does not know its own address |
| `ban_needs_approval` | error | `POST /bans` or `DELETE /bans/{id}` on a range that only `ban.add_range` or `ban.remove_range` may change |
| `blocking_off` | warning (danger) | A server goes from enforce to observe: every port opens again, banned addresses included. Pages show this text, not one of their own |
| `ports_will_close` | warning | Ports in use that the new ruleset closes |
| `short_observation` | warning | Watched for less than 24 hours |

## AI, readiness, settings

| Call | Notes |
|---|---|
| `GET /proposals?status=pending`, `POST /proposals/{id}/reject`, `POST /proposals/{id}/done` | `{"id", "action", "summary", "reason", "risk", "client_name", "created_at", "expires_at", "status", "manual"}`. Every proposal is now carried out through an approval, so `manual` is always false and `done` answers `conflict` |
| `GET, POST /ai/clients`, `PATCH, DELETE /ai/clients/{id}` | Owner. `{"id", "name", "level": "read|propose|act", "tools": [], "server_ids": [], "last_used_at", "enabled"}`; POST returns the secret once |
| `GET /ai/calls`, `POST /ai/disable-all` | |
| `GET /readiness` | `{"items": [{"id", "level": "ok|warning|danger", "title", "detail", "fix"}], "hub": {"replication_lag_seconds", "standby_seen_at", "last_restore_test_at"}}` |
| `POST /readiness/restore-test` | Runs the backup restore test now; returns `{"operation_id"}` |
| `GET, POST /probes`, `DELETE /probes/{id}` | Checks run from the hub: `{"id", "name", "kind": "http|tcp|tls", "address", "last_status", "last_error", "latency_ms", "cert_expires_at", "checked_at"}` |
| `GET /defence`, `POST /defence` | Under-attack mode of the chosen Cloudflare zones: `{"active", "until", "zones": []}`; POST takes `{"enabled", "minutes"}` |
| `GET /alerts/status` | `[{"channel", "ok", "last_sent_at", "last_error", "last_test_at"}]` |
| `GET /audit` | Owner |
| `GET, PUT /settings` | Owner. `{section: {key: value}}`, only the keys in the table below; anything else is refused. Secrets are write-only and read back as `{"set": true}`; `""` clears one. `PUT` answers 204, or 200 `{"warnings": [string]}` when there is something to show the person |
| `POST /settings/alerts/test` | |
| `GET /terminal/{id}` | WebSocket, single use, 30 second window. Binary frames carry terminal data; text frames carry `{"type": "resize", "cols", "rows"}` |
| `GET /stream` | Server-sent events: `server`, `incident`, `proposal`, `operation`, `ban`. Data is `{"id"}`; the client refetches |
| `POST /hooks/deploy/{secret}` | Deploys and service changes from any tool; no session. See [operations.md](operations.md#report-deploys-to-the-timeline) |
| `POST /hooks/coolify/{secret}` | The same for Coolify's own notifications; no session |

### Settings keys

Only an owner writes them, and only `network.cloudflare_cidrs` is written by the hub alone.

| Key | Value | Secret | Step-up |
|---|---|---|---|
| `network.admin_cidrs` | addresses or CIDRs, comma separated; at most 100; no wider than /16 (IPv4) or /48 (IPv6); warns if the caller's address is not in it | | yes |
| `network.mcp_cidrs` | the same, no wider than /8 | | yes |
| `network.cloudflare_cidrs` | read only, written by the hub | | |
| `detect.auto_freeze` | boolean | | yes |
| `detect.disk_percent` | 50 to 99; default 85 | | yes |
| `detect.memory_percent` | 50 to 99; default 90 | | yes |
| `detect.inode_percent` | 50 to 99; default 85 | | yes |
| `detect.overrides` | JSON text: `[{"scope": "server" or "group", "id", "disk_percent", "memory_percent", "inode_percent"}]`, the percentages optional; a server's own wins over its groups', and among groups the lowest wins | | yes |
| `alerts.telegram_min_severity`, `alerts.slack_min_severity`, `alerts.webhook_min_severity`, `alerts.email_min_severity` | `info`, `warning`, `critical` or `""` (same as `info`): the least level the channel receives | | yes |
| `alerts.telegram_bot_token` | text | yes | yes |
| `alerts.telegram_chat_id` | text | | yes |
| `alerts.slack_webhook_url` | http(s) URL | yes | yes |
| `alerts.webhook_url` | http(s) URL | yes | yes |
| `alerts.webhook_secret` | text | yes | yes |
| `alerts.smtp_host` | text | | yes |
| `alerts.smtp_port` | number, 0 to 65535 | | yes |
| `alerts.smtp_username` | text | | yes |
| `alerts.smtp_password` | text | yes | yes |
| `alerts.email_to` | addresses, comma separated | | yes |
| `alerts.quiet_start`, `alerts.quiet_end` | `"HH:MM"` (UTC) or `""` | | |
| `integrations.coolify_url` | http(s) URL without a user name | | yes |
| `integrations.coolify_token` | text | yes | yes |
| `integrations.cloudflare_token` | text | yes | yes |
| `integrations.cloudflare_zone_id` | zone IDs, comma separated | | |

Text values are at most 4096 bytes and hold no control characters.

## Remaining shapes

`web/src/lib/types.ts` is the reference for every response body: the hub returns exactly those field names. All lists use the `items` envelope, including those written `[X]` above. `POST /bans` takes `{"cidr", "reason", "expires_in_seconds"}`.
