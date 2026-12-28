# Architecture

## Processes

| Binary | Runs on | User | Job |
|---|---|---|---|
| `warden-hub` | hub | `warden` | UI, API, MCP, agent gateway, detection, alerts, SQLite |
| `warden-signer` | hub | `warden-signer` | Holds the approval key and the SSH CA. Checks passkeys itself. Listens on a Unix socket only |
| `warden-agent` | every server | root, capability-limited | Observe, enforce, respond |
| `warden-fw` | every server | root, oneshot | Loads the last confirmed firewall at boot, and rolls back an unconfirmed one. Works without the agent |

## Trust

```
person ──passkey──► browser ──► hub ──(payload + assertion)──► signer ──signature──► hub ──► agent
```

- The hub signs *automatic* commands with its own key. Agents trust that key for nothing else.
- *Approved* commands are signed by the signer. The passkey challenge is a hash of the exact command payloads, so the hub cannot swap them after the person agreed.
- The signer keeps its own list of passkeys and roles. The hub's database is not a source of authority.
- Agents pin both keys at enrollment, and take their server ID from their certificate.

- An SSH certificate names one server and one user as its principal (`<server_id>:<user>`), so it opens nothing else.

- An agent trusts the CAs it pinned at enrollment. Only `UpdateTrust`, which a person approves with a passkey, adds a hub or removes a key; renewing a certificate cannot.
- A server's own word about its IP addresses never opens a firewall. An address counts as a source once the hub saw it on that server's authenticated connection, or a person confirmed it.

## What a compromised hub can still do

The signer's key is not in the hub, so it cannot change firewalls, users or anything else that needs a passkey. It can still:

- send every automatic-class command: bans and unbans of automatic bans (within the agent's width and coverage limits), freezing workloads, path tests, snapshots, checks, and confirming or rolling back a firewall change a person approved;
- show a person something other than what they sign. The signer checks that the passkey covers exactly the commands, but the description on screen is the hub's.

Two hubs active at once: an agent obeys only the highest leadership term it has accepted, so the older hub's commands are refused by every agent that has seen the newer one. A hub steps down by itself only when most of at least three servers heard from in the last five minutes report a term at most 16 higher; with fewer it alerts and a person stops it. Writing to one replica path from two hubs raises a critical alert.

## Ports on the hub

| Port | Purpose | Client authentication |
|---|---|---|
| 443 | UI, API, MCP | session or OAuth token |
| 8443 | Agents | client certificate |
| 8444 | Enrollment only | single-use token |

## Packages

Dependencies point downwards. `command`, `core` and `policy` do no I/O.

```
cmd/warden-hub       cmd/warden-signer     cmd/warden-agent, cmd/warden-fw
      │                     │                        │
internal/hub/...     internal/signer         internal/agent/...
      └───────────┬─────────┴──────────┬─────────────┘
             internal/policy      internal/command, internal/core
                                  gen/warden/v1
```

| Package | Owns |
|---|---|
| `internal/command` | Signing and verifying commands |
| `internal/core` | Event kinds and shared limits |
| `internal/policy` | Policy model, compiling it to one `FirewallSpec` per server, lock-out checks, suggestions, simulation, "can A reach B" |
| `internal/pki` | Certificate authority for agents, CSR validation, TLS configs |
| `internal/agent/firewall` | nftables tables `inet warden` and `inet warden_isolate`, confirmation and rollback, bans, traffic observation, conntrack |
| `internal/agent/collect` | Host, container and process metrics |
| `internal/agent/spool` | Bounded on-disk event queue |
| `internal/agent/watch` | Logins, files, jobs, accounts, ports, processes, miner indicators, Docker events, traps |
| `internal/agent/mesh` | WireGuard interface, peers, path probing, relay |
| `internal/agent/respond` | Freeze, unfreeze, kill, restart, evidence snapshot |
| `internal/agent/remediate` | Install security updates, remove an SSH key, quarantine a job |
| `internal/agent/safefs` | File access that follows no symlinks, for directories other users own |
| `internal/agent/crowdsec` | Reads decisions from the local LAPI |
| `internal/agent/runtime` | Enrollment, hub connections, command dispatch, module supervision, safe mode, self-update |
| `internal/hub/store` | SQLite schema, migrations, queries, field encryption, audit chain |
| `internal/hub/detect` | Detection rules, scoring, incident correlation, metric anomalies |
| `internal/hub/gateway` | Agent-facing RPC, command queue, fleet state |
| `internal/hub/auth` | Passkey login, sessions, roles, recovery codes |
| `internal/hub/ops` | Use cases shared by the API and MCP: prepare and complete approvals, proposals, isolation, bans |
| `internal/hub/api` | HTTP handlers and live updates |
| `internal/hub/mcp` | MCP server, AI client identities, quotas |
| `internal/hub/alert` | Telegram, Slack, email, webhook delivery |
| `internal/hub/ha` | Replication health, standby, takeover |
| `internal/hub/adapter` | Coolify and Cloudflare clients |
| `internal/hub/webui` | Embeds the built UI |
| `internal/signer` | Passkey verification, approval rules, SSH CA, Unix socket API and its client |
| `web/` | React UI |
| `deploy/` | Installers, systemd units, release signing, Compose file |
| `test/lab` | Tests on a real Linux machine |

The API and MCP never contain business rules. Both call `ops`, so an AI cannot reach a path a person's request would not be checked on.

## Firewall

Proven in `test/lab/phase0.sh` against real Docker networking:

- One base chain in `inet warden`, hook `prerouting`, priority -150: after conntrack, before Docker's DNAT. It sees the original port, so one rule covers host processes and containers.
- Interfaces `lo`, `docker0`, `br-*` that belong to Docker are trusted. Every other interface is filtered, including new ones.
- Isolation is a separate table with prerouting, forward and output chains at priority -160, because the main chain skips Docker bridges and accepts established connections.
- Never flush the ruleset, never touch another table.

A ruleset is replaced in a single netlink transaction. Before applying it, the agent writes a pending record and starts a transient systemd timer that runs `warden-fw rollback`. Confirming stops the timer and promotes the pending file to the confirmed one. `warden-fw boot` loads only confirmed files.

## Agent state on disk

`/var/lib/warden/`, mode 0700: `identity/` (key, certificate, trust bundle), `command-state.json`, `firewall/{confirmed,previous,pending}.pb`, `bans.pb`, `spool/`, `baseline/`. Every file is written to a temporary name, synced, then renamed.

## Allowed dependencies

Go: `connectrpc.com/connect`, `google.golang.org/protobuf`, `github.com/google/nftables`, `github.com/vishvananda/netlink`, `golang.zx2c4.com/wireguard/wgctrl`, `github.com/coreos/go-systemd/v22`, `github.com/go-webauthn/webauthn`, `github.com/modelcontextprotocol/go-sdk`, `modernc.org/sqlite`, `github.com/coder/websocket`, `github.com/godbus/dbus/v5`, `github.com/google/uuid`, `golang.org/x/{crypto,sys,sync,time,net}`. Docker and CrowdSec are called over their HTTP APIs with the standard library.

Web: React, React Router, TanStack Query, Base UI (`@base-ui/react`), Lucide (`lucide-react`), Inter (`@fontsource-variable/inter`), Recharts, xterm.js. Components start from shadcn/ui on Base UI (`web/components.json`). Styling: Tailwind CSS 4 (`tailwindcss`, `@tailwindcss/vite`), `clsx`, `tailwind-merge`, `tw-animate-css`, `class-variance-authority`. Lint, type check and format: `oxlint`, `oxlint-tsgolint`, `@shadcn/lint`, `oxfmt`. How they are used is in `docs/ui.md`.
