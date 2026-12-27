# Warden: specification of a system to manage and protect servers

> Working name. Version v0.6, dated 2026-12-27. Code exists and has been run in a virtual machine; not yet tested on a real server.
> The assumptions you need to confirm are in [section 17](#17-questions-to-settle).

## 1. Summary

Warden consists of two programs written in Go:

- **Hub**: runs on its own VPS; has the web UI, the database and the MCP server.
- **Agent**: one binary that runs on each server; collects data and applies the firewall.

People only work in the web UI. The engines underneath (CrowdSec, nftables, WireGuard) are installed and configured by Warden.

**Principle:** write the glue, the UI and the permissions ourselves. Do not rewrite the brute-force detection engine, the VPN or the kernel firewall.

### In scope

1. Monitor server status, alert on anomalies, SSH from the browser.
2. Central firewall management. Connect VMs from different providers by IP or over WireGuard, chosen for each rule.
3. Detect unknown logins, changed files, unknown jobs, crypto miners.
4. Block brute force, bots, small HTTP floods.
5. MCP so that AI agents can operate within safe limits.
6. Firewall suggestions from real traffic, intrusion traps, a timeline of changes, a button to isolate a server.

### Out of scope

- Deploying apps, managing containers, domains, SSL: Coolify does this.
- Scanning CVEs in images: Coolify Image Scanning does this.
- Defending against DDoS that saturates bandwidth: software on the VPS cannot do this (see [section 8.3](#83-what-ddos-protection-can-and-cannot-do)).
- Windows servers, Kubernetes, several customers on one hub.

## 2. Measurable goals

These are design targets, not measurements.

| Indicator | Target |
|---|---|
| Agent RAM | ≤ 50 MB |
| Agent CPU when normal | ≤ 1% of 1 core |
| CrowdSec RAM per server | Measured 125–165 MB when idle, up to 227 MB under attack; keep 250 MB free |
| Hub for 50 servers | 2 vCPU, 2 GB RAM, 40 GB disk |
| Server goes offline → alert shown | ≤ 90 seconds |
| Unknown login → alert shown | ≤ 10 seconds |
| IP banned on one server → banned on every server | ≤ 15 seconds |
| Wrong firewall change applied → automatic rollback | ≤ 60 seconds |
| Hub dies | Servers, firewall, new IP bans on the spot and WireGuard keep working. The standby hub takes over within 15 minutes (section 13) |

## 3. Build or reuse

### 3.1 Why Go

| | Go | Rust |
|---|---|---|
| CrowdSec | Written in Go, has a client library | Client must be written from scratch |
| nftables, WireGuard | Libraries from Google and WireGuard | Fewer choices |
| eBPF | `cilium/ebpf` | `aya` is also good |
| MCP | Official SDK | Official SDK exists |
| RAM | A bit higher because of the GC | Lower |

Rust would save a little more RAM but needs much more code written by hand. For the 50 MB target, Go is enough.

### 3.2 Components

| Need | Decision | License | Reason |
|---|---|---|---|
| Detect brute force, scan web traffic | **Use as is** CrowdSec | MIT | Many ready-made rules, actively maintained |
| Block IPs | **Library** `go-cs-bouncer` in the agent, writes to nftables | MIT | One fewer daemon on each server |
| Firewall | **Library** `google/nftables` | Apache-2.0 | Calls the kernel directly, no text parsing |
| Encrypted network between VMs (optional) | **Use** WireGuard in the kernel, through `wgctrl-go` | MIT (library) | Only the key distribution needs to be written |
| Metrics | **Library** `gopsutil` | BSD-3-Clause | Enough for CPU, RAM, disk, network, processes |
| Process tracking | **Library** `cilium/ebpf` | MIT | Catches even very short-lived processes |
| File tracking | Kernel `fanotify`, fallback `fsnotify` | BSD-3-Clause | fanotify reports the PID that changed the file |
| Reading system logs | `go-systemd` | Apache-2.0 | Reads journald |
| Web terminal | `xterm.js` + `golang.org/x/crypto/ssh` | MIT / BSD | No need to write a terminal or the SSH protocol |
| Passkeys | `go-webauthn` | BSD-3-Clause | |
| Hub and agent channel | `connect-go` | Apache-2.0 | RPC with a schema |
| MCP | `modelcontextprotocol/go-sdk` | Moving from MIT to Apache-2.0 | Official SDK |
| Database | SQLite (WAL) | Public domain | No separate database server needed |
| Permissions, command approval, UI, anomaly scoring | **Written by us** | | This is the part with our own value |

### 3.3 Considered but not used

| Tool | Reason |
|---|---|
| Wazuh | Heavy for the need: the all-in-one edition recommends 8 GB RAM |
| Tetragon, Falco | Good, but add a heavy daemon on each server. Keep for later if our own eBPF code is not enough |
| NetBird | Good, but adds a second control system and UI. Reconsider if most servers sit behind NAT |
| Teleport | Strong at SSH but far too big for the need |
| Beszel | Small monitor, MIT, but without security features. Study its approach, do not fork it |

## 4. Architecture

```
   Browser     ──HTTPS──┐          ┌──HTTPS── AI agent (MCP)
                        ▼          ▼
              ┌──────────────────────────────┐
              │ HUB (own VPS)                │
              │  warden-hub                  │
              │   ├ Web UI + API             │
              │   ├ MCP server               │
              │   ├ Policy, detection, alert │
              │   └ SQLite                   │
              │  warden-signer (own user)    │
              │   └ signing keys, SSH CA     │
              │  Litestream → S3             │
              └──────────────▲───────────────┘
                             │ agent calls out, mTLS :8443
          ┌──────────────────┼──────────────────┐
          │                  │                  │
   ┌──────┴──────┐    ┌──────┴──────┐    ┌──────┴──────┐
   │ VM A        │◄──►│ VM B        │◄──►│ VM C        │
   │ agent       │ WG │ agent       │ WG │ agent       │
   │ crowdsec    │    │ crowdsec    │    │ crowdsec    │
   │ Coolify     │    │ app         │    │ app         │
   └─────────────┘    └─────────────┘    └─────────────┘
        Between VMs (WG): goes by IP or WireGuard, depending on the rule
```

**Main decisions**

- **The agent calls out to the hub.** The agent opens no management port on the server.
- **The hub is not installed alongside Coolify.** If Coolify is taken over or dies, there is still a place to watch from.
- **There is no "run any shell command".** The agent only accepts a fixed list of typed commands.
- **The signing keys live in a separate process.** `warden-signer` runs as another user and checks the passkey itself before signing. Taking over the web UI is not enough to issue dangerous commands.

### 4.1 Hub and agent channel

- Two-way stream over mTLS. Each agent has its own certificate, valid 30 days, renewed automatically.
- Each change command has: an ID, the target server, an expiry time, an increasing sequence number, and a signature. The agent refuses a command with a bad signature, an expired one, or a repeat.
- Commands come in two classes, signed with two different keys:
  - **Automatic** (the hub's key): time-limited IP bans, freezes, syncing the ban list, running checks, testing network paths. The agent limits these itself, because the hub could be taken over: at most 7 days per ban command; no bans on ranges wider than /24 (IPv4) or /48 (IPv6); the total of automatic bans must stay under about 1 million IPv4 addresses; a ban that a person approved cannot be lifted automatically; at most 3 freezes per hour, 5 at the same time, each ending by itself after 24 hours; never touches the hard allowlist or system services.
  - **Needs approval** (the signer's key, requires a passkey): change the firewall, change the allowlist, turn WireGuard on or off, choose a relay, kill, unfreeze, restart, update the agent, terminal, isolate and lift isolation, set traps.
- Network loss: the agent stores events on disk, up to 200 MB, and sends them later when the network is back. Security events are kept first; metrics are dropped first.
- The agent and the hub accept a difference of one minor version.

The agent's command list:

```
ApplyFirewall   ConfirmFirewall   RollbackFirewall
SyncBans        SyncMeshPeers     SyncAllowlist   SetRelayRole
FreezeWorkload  UnfreezeWorkload  KillProcess
RestartUnit     (only units in the allowlist)
TestPath        (test connection, MTU, speed between two servers)
OpenSSHTunnel   (only to sshd on localhost)
CollectSnapshot UpdateAgent       RunCheck
IsolateServer   ReleaseIsolation  BlockIsolatedPeer
SetTraps        ObserveTraffic
```

### 4.2 Adding a server

1. In the UI, click **Add server**, give it a name, and choose a group.
2. The UI shows an install command, with a single-use token valid for 15 minutes.
3. Run that command on the server. The script checks the binary's signature before installing it.
4. The agent creates its key locally and sends a certificate request. The private key never leaves the server.
5. The agent scans the current state: open ports, Docker, Coolify, ufw/firewalld, users, SSH keys, cron.
6. The server enters **observing** mode. Nothing is blocked until a person clicks to turn blocking on.

## 5. Module A: server monitoring

### 5.1 Data

| Group | Contents | Interval |
|---|---|---|
| Heartbeat | Alive, latency | 15 seconds |
| Machine | CPU, load, RAM, swap, disk, inodes, disk I/O, network, steal | 15 seconds |
| Containers | CPU, RAM, status, restart count | 30 seconds |
| Processes | Top 20 by CPU and by RAM | 30 seconds |
| System | OS, kernel, pending patches, reboot required | 6 hours |
| External checks | HTTP, TCP, TLS certificate expiry (run from the hub) | 60 seconds |

Storage: raw data for 48 hours, 1-minute averages for 14 days, 15-minute averages for 1 year. Each measurement from a server is one combined row, not one row per indicator.

### 5.2 Anomalies

No machine learning in the first version. There are two kinds:

- **Fixed thresholds:** disk > 85%, disk expected to fill within 24 hours, RAM > 90% for 10 minutes, server offline.
- **Deviation from habit:** compared with the median of the same time window over the past 14 days. Raised only when the deviation is large and lasts longer than 10 minutes. Enabled after 7 days of collection.

### 5.3 SSH from the browser

1. The person clicks **Terminal** and confirms with a passkey.
2. The signer issues an SSH certificate valid for 5 minutes, for exactly one server and one user.
3. The hub goes through the agent's tunnel to `sshd` on localhost. The browser shows it with xterm.js.
4. The session is recorded in asciicast format and kept for 90 days.

Requirements:

- Do not store the user's SSH private keys or passwords.
- Install the CA through a separate file in `sshd_config.d`, and run `sshd -t` before reloading.
- **Do not edit the `authorized_keys` that Coolify uses.** Do not turn off root login by key.
- Sessions through the tunnel appear in the `sshd` log as coming from `127.0.0.1`. The module that detects unknown logins must match the certificate ID with the session the hub issued; if it does not match, raise a critical alert.
- Recordings may contain sensitive information, so they must be encrypted and visible only to the Owner.
- Explain how to get into a server if the hub dies: SSH with a backup key from an admin address, or the provider's console.

## 6. Module B: firewall and connections between VMs

### 6.1 What the person sees

The UI is a table of "who may reach where", with no nftables syntax:

| From | To | Port | Path | Action |
|---|---|---|---|---|
| Internet | Group `web` | 80, 443 | IP | Allow |
| Group `app` | Group `database` | 5432 | WireGuard | Allow |
| `app-1` | `redis-1` | 6379 | IP | Allow |
| Admin addresses | All | 22 | IP | Allow |
| Coolify server | All | 22 | IP | Allow (locked) |
| Everything else | All | All | All | Block |

The **Path** column is a choice of **IP** or **WireGuard** for each rule; details in section 6.4. WireGuard can only be chosen when both ends are servers with the agent installed.

The source and target can be a server, a group, an IP/CIDR, or a ready-made list such as the Cloudflare IP ranges. Before anything is applied, the UI shows the difference in plain words: "Open port 5432 on `db-1` for `app-1`, `app-2`".

### 6.2 How it works alongside Docker and Coolify

The problem: ports that Docker publishes do not go through the `INPUT` chain, so ufw cannot block them.

Design:

- Warden has its own table `inet warden`, and only changes this table. **It never runs `flush ruleset`.**
- Filtering happens at the `prerouting` hook, priority `-150`: after conntrack, before Docker's DNAT. The original port is still visible here, so one rule applies to both apps on the host and containers.
- Filter incoming traffic on **every** network card of the machine, including public, the provider's private network, and `wg-warden`. Only loopback and Docker's bridges are skipped. A new network card that appears is filtered by default.
- Warden only blocks. A port that Warden lets through still has to pass the other firewalls on the machine.

Illustration, not yet run:

```nft
table inet warden {
  set ban4   { type ipv4_addr; flags interval, timeout; }
  set ban6   { type ipv6_addr; flags interval, timeout; }
  set admin4 { type ipv4_addr; flags interval; }

  chain pre {
    type filter hook prerouting priority -150; policy accept;
    iifname { "lo", "docker0", "br-*" } accept   # the agent fills in the real Docker bridge names
    ct state established,related accept
    ip  saddr @admin4 tcp dport 22 accept
    ip  saddr @ban4 drop
    ip6 saddr @ban6 drop
    ct state invalid drop
    meta l4proto { icmp, ipv6-icmp } limit rate 50/second accept
    udp dport 51820 accept   # only present when the server uses WireGuard
    iifname "eth0" tcp dport { 80, 443 } accept
    # path = IP: app-1 (203.0.113.11) to Redis
    iifname "eth0" ip saddr 203.0.113.11 tcp dport 6379 accept
    # path = WireGuard: app-1 to Postgres
    iifname "wg-warden" ip saddr 10.90.0.11 tcp dport 5432 accept
    counter drop
  }
}
```

Points that must be handled:

- A ban cuts the open connections that the banned IP started, using rules that match by connection direction. Only inbound traffic is blocked: banning one IP by mistake does not break the apps' outbound calls. Blocking outbound traffic to the control server belongs to the isolation feature (section 7.9).
- IPv6 needs Neighbor Discovery to be let through without a rate limit, otherwise a server can lose its IPv6 network.
- DHCP replies must be let through on providers that use DHCP.
- Network card and Docker bridge names are detected automatically, not hard-coded. A bridge that the user creates outside Docker is still filtered.
- If ufw or firewalld is on: only warn and suggest how to switch, never turn them off automatically.
- Docker uses the experimental nftables backend: test it separately before supporting it.

### 6.3 Not locking yourself out

1. The agent checks the new rules locally. It refuses if they would cut the path to the primary hub or the standby hub, SSH from admin addresses, or Coolify's SSH.
2. It saves the current rules, then applies the new ones in one transaction.
3. The agent must reconnect to the hub over a **new connection**; old connections do not count.
4. The person clicks **Keep changes** within 60 seconds. If they do not, the server rolls back to the old rules.
5. The rollback timer runs as an independent systemd timer, so the rollback still works even if the agent dies.
6. A change across several servers runs one after another: 1 server, then 25%, then the rest. On an error, it stops.

### 6.4 Connections between VMs: IP or WireGuard

Both can be used side by side, even on the same server. A system that does not use WireGuard still has every other feature.

| | IP | WireGuard |
|---|---|---|
| How it is recognised | Source IP address | The server's key |
| Encryption | None; the app turns on TLS itself | Yes |
| The app connects to | Public IP or the provider's private IP | IP `10.90.x.x` |
| Suited to | Same private network, or connections that already use TLS | Traffic over the internet without encryption |

The first time, the UI preselects **IP**, then remembers the last choice. The UI always shows the address and port to copy into the app's configuration.

**When IP is chosen**

- The person picks a server name, and Warden fills in the IP. If the server has several IPs, Warden detects the one it actually uses to call out, and lets the person choose again.
- Two servers on the same private network: suggest using the private IPs. Warden checks that both sides can reach each other before suggesting it.
- A server's IP changes: Warden reports it and prepares a proposal to update the rule. It **does not change it itself**, because every firewall change needs a person's approval.
- A rule that goes over the internet to an unencrypted port (5432, 3306, 6379, 27017): the UI warns and suggests turning on TLS or switching to WireGuard. It still allows saving.
- UDP: warn that the source IP can be spoofed.

**When WireGuard is chosen**

- WireGuard is only set up on a server that has at least one rule using it. When the last such rule is deleted, the interface is removed and the UDP port is closed.
- Each server has one IP in `10.90.0.0/16`; this range can be changed if it clashes with Docker or an existing network.
- The agent creates its key locally and sends only the public key to the hub. The hub distributes the peer list.
- Servers connect directly to each other. A peer is created **only if** a rule allows traffic between the two servers.
- `AllowedIPs` is exactly one IP for each peer, so a server cannot pretend to be another server's IP.
- Two servers on the same private network run WireGuard over their private IPs.
- After connecting, it tests large packets and adjusts the MTU if packets are dropped.
- If a direct connection is not possible, traffic goes through a relay server; see section 6.5. The hub is never on the data path.

**Moving a rule from one option to the other**

The app's address will change, so the old path is not cut at once:

1. Warden opens the new path, keeps the old one, and tests the connection.
2. The UI shows the new address so the person can update the app's configuration.
3. The UI counts the connections still using the old path.
4. The person clicks **Close old path**. Warden reminds them if it is still open after 7 days.

The **Compare speed** button measures the latency and bandwidth of both paths, at most 10 seconds per path.

### 6.5 Several paths, no shared bottleneck

**The default is a direct connection.** `app-1` calling `db-1` does not go through any other machine, so one server dying does not affect the other pairs.

A relay server is only used when:

- both servers are behind NAT, or
- the direct connection is broken or far too poor, or
- the person chooses to route a server pair through a relay.

**What the person chooses in the UI**

- Turn the **Relay** role on for as many servers as needed. At least 2 are recommended, from different providers. A server must have a public IP.
- For each **pair of servers** that uses WireGuard, choose **Automatic** (direct first, relay after), **Direct only**, or **Chosen relay order**. All WireGuard rules between those two servers share one path.
- Set a bandwidth limit for each relay, so that relaying does not starve the apps running on that machine.

**How it works**

- The two ends still share one end-to-end encrypted WireGuard connection. The relay only forwards encrypted UDP packets: **it has no keys and cannot read the data**.
- Changing the path only changes the peer's endpoint address. Private IPs, firewall rules and the app configuration stay the same.
- A relay only forwards for server pairs that have been approved, so outsiders cannot use it as a stepping stone.
- Packet forwarding is a small feature inside the agent, off by default.

**Automatic switching when something fails**

- The agent checks each path every 5 seconds, and switches path after 3 consecutive failures. The goal is recovery within 20 seconds.
- The agent **decides locally**, from the approved relay list. It can still switch even if the hub is dead.
- The old path must be stable for 5 minutes before it is used again, to avoid flapping back and forth.
- Server pairs are spread across several relays according to load. A pair uses one path at a time; bandwidth is not added together.
- A relay that is out of bandwidth: new pairs go to another relay, and the UI reports it.

**Not solved:** if `db-1` itself dies, no path can save it. Databases need replicas and apps need several running instances.

### 6.6 Firewall suggestions from real traffic

Purpose: the person does not have to remember which server calls which.

**Observation**

- Starts as soon as a server is added, in **observing** mode. Lasts 7 days by default, adjustable up to 30 days.
- Records only: source IP, original port before Docker's DNAT, protocol, connection count, first and last seen time. **It does not read packet contents.**
- Uses nftables dynamic sets at the same point as the firewall, held in the kernel. Sets have a size limit, so a port scan cannot use up RAM.
- Only counts connections that got a reply. A failed port scan does not become a suggestion.

**Suggestions**

| What is observed | Suggestion |
|---|---|
| Managed servers call each other | Allow exactly that pair, on exactly that port |
| Many unknown IPs call 80, 443 | Open to the Internet, or only to Cloudflare if the source is Cloudflare |
| Unknown IPs call SSH, database, Redis, a dashboard | **Do not suggest allowing.** Put them in a "Needs your review" list |
| An open port that nobody uses | Close it |
| Many servers of the same kind | Merge into one group rule |

Each suggestion comes with evidence: how many connections, from where, and when last.

**Before applying**

- A **Dry run on old data** button: "If this rule set is applied, 3 connections in the last 7 days would be blocked", with the list.
- A reminder that monthly jobs or backup paths may not have appeared yet. Add those rules by hand.
- Applying still needs approval and goes through the rollback mechanism in section 6.3.
- After it is turned on, the UI shows connections from your own servers that are being blocked, with an **Allow** button for a quick fix. This button still needs approval.

**Limit:** if the server was already compromised earlier, the attacker's traffic is also in the data. For that reason, no suggestion is ever applied automatically.

## 7. Module C: intrusion detection

### 7.1 Unknown logins

Sources: the `sshd`, `sudo` and `su` logs from journald; fallback `/var/log/auth.log`.

| Sign | Level |
|---|---|
| Success after ≥ 5 failures from the same IP | Critical |
| Root logs in with a password | Critical |
| SSH key never seen before | High |
| IP or network provider (ASN) never seen before | High |
| New user, or a user added to the `sudo` or `docker` group | High |
| Unusual login time | Low, only adds to the score |

Each alert has a **That's me** button and a **Not me** button. "Not me" opens the steps ready to run: block the IP, end the session, remove the key, isolate the server.

### 7.2 Changed files

Default watch list:

- Accounts: `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/sudoers*`, `/etc/pam.d`
- SSH: `/etc/ssh`, every `~/.ssh/authorized_keys`
- Autostart: systemd directories, `/etc/cron*`, `/var/spool/cron`, `/etc/profile.d`, `/etc/rc.local`
- Implants: `/etc/ld.so.preload`, `/usr/local/bin`, `/usr/local/sbin`
- System binaries: compared with the package manager's data, once a day
- Directories the user adds

How it works: real-time watching, plus periodic hash scans. **The baseline is stored on the hub**, so someone who takes over the server cannot change the original copy. A change at the same time as an `apt`/`dnf` run is grouped into one "system update" entry, and the hashes are checked per package. The contents of `/etc/shadow` and private keys are never sent to the hub; only their hashes are.

### 7.3 Unknown jobs and processes

- Compare cron, systemd timers/services and `at` with the baseline.
- A process running from `/tmp`, `/dev/shm`, `/var/tmp`, or from a file that has been deleted.
- A web server or database that spawns a shell.
- A new port opened that is not in the policy.
- A container running with `--privileged`, mounting `/` or `docker.sock`, except Coolify and approved items.
- A new kernel module.

### 7.4 Crypto miners

No single sign is certain on its own, so the signs are scored:

| Sign | Points |
|---|---|
| Hash matches a known miner | 100 |
| Connection to a known mining pool | 60 |
| Parameters such as `stratum+tcp`, `--donate-level`, `randomx` | 60 |
| Running from `/tmp`, `/dev/shm` or a deleted file | 40 |
| CPU > 80% for 10 minutes and this process has never been seen before | 30 |
| Name disguised as a kernel thread but with an executable file | 40 |
| Spawned by a web app or a new cron job | 20 |

- From 50 points: alert.
- From 100 points, with at least two kinds of sign or a matching hash: freeze, if the person has turned on automatic handling.

**Freeze instead of kill:** use the cgroup freezer or `docker pause`. This keeps the evidence and can be undone. If the process shares a cgroup with another service, only that process is stopped, with `SIGSTOP`. Coolify builds often use a lot of CPU, so they have their own exception list.

### 7.5 Incidents

Related signals on the same server within 30 minutes are grouped into one **incident** with a timeline. For example: "login from an unknown IP → cron job added → new process using CPU". This is the unit that both people and AI work on.

### 7.6 Limits to be stated plainly

Someone with root can switch off or fool the agent. The hub reports when the agent goes silent, and the data sent earlier stays intact. When root may have been lost, the right step is to isolate the server and reinstall it, not to "clean it up".

### 7.7 Intrusion traps

Place things that look valuable but that nobody has a reason to use. Anyone who touches them is a very strong signal.

| Trap type | How it is detected |
|---|---|
| Fake file, for example `/root/backup-passwords.txt` | `fanotify` reports when the file is opened, with the process and the user |
| Fake SSH key in `~/.ssh` | This key cannot log in anywhere. Reported when its fingerprint appears in the SSH log of any server |
| Fake account in a configuration file | Reported when someone tries to log in over SSH with that name |
| Fake port, listening only on the WireGuard IP | Reported when another server connects to it |

- Turned on with one button for each server. Warden creates different content and locations on each machine.
- **A trap never contains a password, key or token that works.** It grants no access anywhere.
- Do not place a fake port on the Internet, because constant bot scans would make the alerts worthless.
- Alert level: critical; opens an incident straight away and suggests isolating the server.
- Backup tools, `updatedb` and virus scanners may open trap files. For the first 48 hours, Warden lists the processes that touched a trap, so the person can exclude them by path, user and hash.
- A fake SSH key needs `LogLevel VERBOSE` so that the log contains the fingerprint. Warden suggests turning it on, and runs `sshd -t` before reloading.
- The location of a trap is not returned through MCP and is not written to the ordinary log.
- Someone with root who knows about Warden can find the traps. This is an extra layer, not a replacement for the other detections.

### 7.8 "What just changed?"

One shared timeline for all changes, to answer the first question when something breaks.

| Source | Change |
|---|---|
| Coolify's notification webhook | Deploy result; adds the person who did it and the commit if the payload or API provides them. The webhook only accepts requests from Coolify's IPs, through a URL that contains a secret |
| Docker events | Containers created, stopped, restarted, image changed. Still works when Coolify dies |
| Warden | Firewall changes, path switches, approved proposals, hub changes |
| System | Package updates, reboots, service, user and cron changes |
| Files | Changes listed in section 7.2 |
| Access | Logins, terminal sessions |
| Outside the server | TLS certificates and DNS records that changed |

- Changes appear as vertical lines on the CPU, RAM and HTTP error charts.
- From an incident, click **What happened before?** to see the previous 60 minutes, sorted by closeness in time and by relevance: same app, same server, servers that are connected.
- The UI writes "happened before", **not "cause"**. Coinciding in time is not necessarily the cause.
- People can add their own manual notes, for example "started the ad campaign".
- Values of environment variables are not stored; only the names of the variables that changed are recorded, if the source provides them.
- Uses the shared `events` table, kept for 90 days.

### 7.9 Isolating a server

One button to cut a server suspected of being hacked off from everything else, while still allowing it to be investigated.

**Before clicking**, the UI shows: which apps will stop, which servers depend on it, whether this machine is a relay, Coolify, or the main database. Confirmation with a passkey is required. The hub cannot be isolated.

**When clicked**

1. Take a quick snapshot of processes, connections and login sessions, for at most 15 seconds. If it fails or times out, carry on anyway.
2. On that server: block inbound, outbound and container traffic. Keep only the two hubs and SSH from admin addresses.
3. **On every other server:** remove the WireGuard peer and block this server's IP. Someone with root can remove the rules on the hacked machine, but cannot remove them on the other machines.
4. Cut the open connections by deleting conntrack entries. End terminal sessions and revoke the SSH certificates issued for that machine.
5. Keep collecting evidence: logs, cron, services, SSH keys, kernel modules, hashes of important files, the list of containers and images.
6. Open an incident, with a to-do list: take a snapshot at the provider, change the passwords and tokens that were stored on the machine, build a new machine.

**Technical details**

- Uses its own table `inet warden_isolate`, with `prerouting`, `forward` and `output` hooks. The normal rules in section 6.2 are not enough, because they skip Docker bridges and let open connections through.
- Keeps open only the exact IP and port of the hub, plus the SSH port for admin addresses. DNS is blocked too. The agent uses the hub IP it has stored.
- SSH from Coolify is cut by default, because Coolify could redeploy or overwrite the evidence.
- **Not rolled back after 60 seconds** as an ordinary firewall change is. It stays in place after a reboot. Before applying it, the agent checks that the path to the hub and admin SSH are still open; if they are not, use the provider's console.
- A server that is offline is still isolated from the other machines' side. Commands for the server itself wait until it reconnects.
- At most one third of the servers at a time, rounded up, so that a misclick cannot stop the whole system.
- Evidence is encrypted, hashed, uploaded to S3, and visible only to the Owner. Container environment variable values are masked.
- No RAM capture in the first version.

**Lifting isolation** needs a passkey and a reason. The UI recommends building a new machine instead of reusing this one. When it is lifted, the server returns to its previous rule set, and the bans on the other machines are lifted too.

AI can only **propose** isolation. Automatic isolation is not part of this version, because a false alarm would stop an app.

## 8. Module D: blocking attacks

### 8.1 Brute force and bots

- CrowdSec on each server reads the SSH log and Coolify's Traefik access log.
- Turn on Traefik's access log by following the instructions in the UI. Warden does not change Coolify's proxy configuration itself.
- Each server runs a full CrowdSec, including the LAPI, which only listens on localhost. **Each server detects and blocks on its own**, without needing the hub or WireGuard.
- The agent reads the decisions locally, checks the allowlist, blocks at once, then reports to the hub.
- The hub combines the bans from every server and pushes them to the other servers. If the hub dies, only **sharing** between servers is lost; when a hub is back, it catches up.
- The agent writes to an nftables set with timeouts. Even if the agent or the hub dies, the bans remain in the kernel until they expire. The agent keeps a copy so it can reload them after a reboot.
- The ban duration increases with repeat offences: 4 hours, 24 hours, 7 days.

### 8.2 Avoiding false bans

- **Hard allowlist:** both hubs, every server, Coolify's IP, admin addresses, Cloudflare IP ranges if used. Checked on both the hub and the agent.
- The addresses of the other servers in the system are never banned; this list only exempts them from bans and does not open any port.
- Instead of a ban, when a server is asked to be banned by another server, or when many failed logins come from it, the hub opens a critical incident about the source server, suggests isolating it, and does not share a ban.
- A website behind Cloudflare: blocking in nftables has no effect, because the source IP is Cloudflare's. Blocking must be done in Traefik with the CrowdSec plugin (Apache-2.0) or through the Cloudflare API, and Traefik must see the real client IP.
- More than 200 new IPs banned within 5 minutes from automatic sources: pause automatic banning and tell the person. The community blocklist that CrowdSec on each server receives by itself is not replayed by the hub to other servers; otherwise a compromised server could make the whole cluster ban wrongly in bulk.

### 8.2b Filtering web requests (WAF)

We do not write our own WAF. We use CrowdSec AppSec, which is already available on each server; it is turned on or off per server in the UI:

- **Off**: the default.
- **Log only**: records suspicious requests without blocking them. Run it for a few days to see which apps are wrongly flagged.
- **Block**: returns 403 for requests that match rules for known exploits.

Turning it on or changing the level needs approval with a passkey. Coolify's Traefik needs the CrowdSec bouncer plugin attached once; Warden gives instructions for this step but does not change Coolify's configuration itself. If AppSec does not respond, the request is still let through, so that the app does not die because of the WAF. A WAF reduces the risk from common vulnerabilities; it does not replace patching the app.

### 8.3 What DDoS protection can and cannot do

| Type of attack | Warden | Needs more |
|---|---|---|
| Small SYN flood | SYN cookies, a limit on new connections per IP | |
| Small HTTP flood | CrowdSec, limits at Traefik | |
| Large HTTP flood, many IPs | Detection, turn on defensive mode | Cloudflare |
| Saturating the bandwidth | **Detection only** | Cloudflare or the provider |

**Defensive mode**, one button in the UI: tighten connection limits, allow only Cloudflare IPs to 80/443, turn on "Under Attack" through the Cloudflare API, and turn it off automatically after the chosen time. The Cloudflare token only has rights on the chosen zone.

## 9. MCP for AI agents

### 9.1 Principles

AI reads logs, and logs can contain text written by attackers. So the limits must sit on the server, not depend on the AI behaving well.

1. There is no tool that runs a shell, reads arbitrary files, or opens SSH.
2. The AI does not approve its own proposals.
3. Data from servers is returned in its own field, marked as untrusted, cut to length, and with secrets masked.
4. Each AI agent has its own identity, server scope and limits.
5. Every call is written to the audit log.
6. The UI has a **Stop all AI** button.

### 9.2 Three permission levels

**Level 1: read.** The default.

`list_servers`, `get_server_health`, `query_metrics`, `list_incidents`, `get_incident`, `list_logins`, `list_file_changes`, `list_processes`, `list_scheduled_jobs`, `get_firewall_policy`, `explain_connection` (why A cannot reach B), `list_bans`, `get_security_posture`, `list_changes` (what changed before a given time), `list_firewall_suggestions`, `simulate_firewall_change` (dry run on old data)

**Level 2: propose.** Creates a request; the person approves it in the UI with a passkey.

`propose_firewall_change`, `propose_kill_process`, `propose_unfreeze`, `propose_restart_service`, `propose_remove_ssh_key`, `propose_remove_job`, `propose_update_packages`, `propose_isolate_server`

In this first version, proposals that have no matching agent command yet (removing a key, removing a job, updating packages) only show instructions to the person.

**Level 3: act within limits.** Off by default; turned on tool by tool.

| Tool | Limits |
|---|---|
| `ban_ip_temporarily` | At most 24 hours, 20 IPs per hour, one IP per call, does not touch the allowlist |
| `freeze_workload` | Only within an incident scoring ≥ 100 points, 3 times per hour, does not touch protected services |
| `acknowledge_incident` | Does not delete, does not lower the severity |
| `run_check` | Only the existing checks, read-only |

### 9.3 Approval process

```
AI proposes → hub checks the policy and runs a dry run → UI shows the difference + reason + risk
→ person confirms with a passkey → signer checks and signs → agent carries it out
→ checks itself after running → on error, rolls back → writes to the audit log
```

A proposal expires after 30 minutes. The signature is tied to exactly the content that was approved; changing the content means approving it again.

### 9.4 Authentication

- Streamable HTTP, following the MCP spec version 2026-07-28 and Go SDK v1.7 or later.
- OAuth 2.1 with the scopes `read`, `propose`, `act:<tool>`. Tokens last 1 hour and must be issued specifically for Warden.
- Tokens are not passed on to any other service. Tokens are never in the URL.
- By default, the MCP endpoint is open only to IPs in the allowlist or over WireGuard.

### 9.5 Scheduled AI scans

The UI has an **AI schedule** section, by default once a day. Warden does not fix any particular model: an external AI agent connects through MCP. The result is a report and proposals waiting for approval. Urgent detection is still done by Warden's rules, **without depending on the AI**.

## 10. Web UI

| Screen | Main content |
|---|---|
| Overview | A one-line verdict, a map with one card per server and the links between them, what needs attention, open incidents, items waiting for approval |
| Servers | List, charts, containers, processes, terminal |
| Incidents | Timeline, evidence, "What happened before?", action buttons, **Isolate server** button |
| Changes | All changes to the system, filtered by app, server, person |
| Firewall | "Who may reach where" table, suggestions from real traffic, dry run on old data, preview, history, rollback |
| Connections | Diagram of which server can reach which, IP or WireGuard path, direct or through which relay, status and speed of each pair |
| Ban list | IP, reason, duration, lift ban |
| Waiting for approval | Proposals from AI and from other people |
| AI | Connected agents, permissions, limits, audit log, stop button |
| Readiness | Single points of failure, backup age, standby hub status, drill button |
| Settings | Users, alerts, backup, integrations |

Requirements:

- Every setting can be made in the UI; no file editing needed.
- New users can start straight away thanks to templates: "Coolify web server", "Internal database", "Main Coolify server".
- Usable on a phone, at least for viewing incidents and approving.
- English only.
- Dark by default, with a light theme. Layout and colours follow Linear: a quiet side menu, the open view as a framed sheet with its title and actions in a thin bar, one-line rows, and the facts about a record in a column beside it. Sand is the one accent colour. The fleet map is a dotted canvas with server cards joined by lines. Red, amber and green mean state only, and always come with an icon or words.
- Frontend: React + TypeScript + Vite, embedded directly in the hub binary.

Alerts are sent through Telegram, Slack, email and webhooks. They are de-duplicated, with quiet hours (except for critical alerts), and there is a test-send button.

## 11. Security of Warden itself

The hub controls every server, so it is the most valuable target.

| Risk | Measure |
|---|---|
| Admin account lost | Passkey required; no sign-in with a password alone |
| Web UI taken over | The signer is a separate process, and checks the passkey itself for dangerous commands |
| Whole hub taken over as root | Agents still refuse commands outside the list, and rules lock themselves. **Remaining risk:** the attacker gets the signer key and the SSH CA, and so can get into every server. The standby hub also holds keys, so it must be protected as well as the primary hub. Both must be dedicated machines with as few open ports as possible |
| One agent taken over | The certificate only has rights over that server; it cannot read data from other servers |
| Malicious update installed | Binaries are signed, the agent checks the signature, updates go out in batches, the signing key is kept outside the hub |
| Attacker erases traces | The audit log is a hash chain, replicated continuously to S3, with delete protection if the provider supports it |
| AI tricked by log content | Permission limits in section 9 |

- Roles: **Owner** (full control), **Operator** (handles incidents, edits the firewall), **Viewer** (read only).
- These actions need a passkey confirmation again: opening a terminal, editing the firewall, approving proposals, adding users, changing AI permissions.
- The agent runs as root because nftables and eBPF need it, but is restricted with systemd (`NoNewPrivileges`, minimal capabilities, `ProtectSystem`).
- Secrets in the database are encrypted. The encryption key is not included in backups.
- Recovery codes are issued in advance to the Owner, so losing a passkey does not lose the system.

## 12. Data

| Table | Main content |
|---|---|
| `servers`, `groups` | Name, group, IP, OS, agent version, mode |
| `metrics_raw`, `metrics_1m`, `metrics_15m` | Measurements combined per server |
| `events` | Normalised events: time, kind, server, data, level |
| `incidents` | Grouped events, score, status, the person handling it |
| `baselines` | Approved files, jobs, ports, keys, processes |
| `policies`, `policy_versions` | Firewall rules, path (`ip` or `wireguard`), version, editor |
| `server_addresses` | Public IP, private IP, outbound IP, last time seen |
| `traffic_observations` | Source, port, protocol, connection count, first seen, last seen |
| `firewall_suggestions` | Suggested rule, evidence, approval status |
| `traps` | Type, server, location (encrypted), exceptions |
| `isolations` | Server, who clicked, reason, time, evidence location |
| `bans`, `allowlist` | IP, source, reason, duration |
| `mesh_peers` | Public key, private IP, endpoint, path in use |
| `relays` | Server acting as relay, priority order, bandwidth limit, current load |
| `proposals`, `approvals` | Content, hash, approver, signature |
| `users`, `passkeys`, `ai_clients` | Identity and permissions |
| `audit_log` | Append-only, hash chain |

Retention: events 90 days; incidents and the audit log 1 year, adjustable. The database is split into two files: `core.db` (configuration, incidents, audit log, events), replicated continuously, and `metrics.db`, backed up daily. Details in section 13.3.

## 13. Durability and uptime

### 13.1 Principles

1. **Warden must never make a server less stable.** If the hub, the agent or CrowdSec dies, the apps still run and the firewall stays in place.
2. **Protection happens locally.** Detection, IP bans, rollback and path choice are done by the agent itself. The hub only coordinates.
3. **Losing the hub costs convenience, not safety.**
4. **A restore that has never been tested counts as no backup.**

### 13.2 What happens when each part dies

| Part that dies | Still running | Temporarily lost | Recovers by itself |
|---|---|---|---|
| Hub | Apps, firewall, local bans, WireGuard | UI, MCP, sharing of bans | The standby hub alerts at once and takes over when confirmed |
| Agent | Apps, firewall, bans, WireGuard (in the kernel) | Monitoring, new IP bans | systemd starts it again |
| CrowdSec | Apps, firewall, connection limits | Blocking new brute force | systemd starts it again; the agent reports it |
| Signer | Everything automatic | Firewall changes, terminal | systemd starts it again |
| S3 | Everything | Replication; higher risk of data loss | Alerts after 5 minutes, sends the backlog later |
| Network between hub and servers | As when the hub dies | Data arrives late | The agent buffers and sends the backlog later |
| Link between VMs | The other pairs | That pair's connections | Switches to a relay (section 6.5) |
| A whole server | Other servers | Apps on that server | Section 13.7 |

### 13.3 Primary hub and standby hub

```
        Primary hub (provider 1)            Standby hub (provider 2)
        receives commands, controls         only watches and alerts
              │                                      ▲
              └── Litestream, every second ──► S3 ───┘
                                      (provider 3)

        Every agent already knows the addresses and keys of both hubs
```

**Choose one primary hub and one standby hub, switched with one button.** No self-electing cluster is used yet, because:

- A self-electing cluster needs at least 3 machines, which costs more and is harder to run.
- When the hub dies, the apps and the firewall do not stop, so there is no need to switch within seconds.
- A wrong automatic switch could leave two hubs both issuing commands. For a firewall-control tool, that is more dangerous than waiting a few minutes.

| Option | Conclusion |
|---|---|
| Litestream + S3 | **Chosen.** Apache-2.0, still maintained, does not change the database |
| LiteFS | Rejected: the repository is archived |
| rqlite, clustered PostgreSQL | Kept for later, in case the hub needs to switch automatically or there are more than 200 servers |

**Replication**

- `core.db` is pushed to S3 every second by Litestream. This is asynchronous replication, so the last few seconds of data may be lost.
- From version 0.5, Litestream no longer encrypts on the machine itself. Secrets, command contents and trap locations are encrypted field by field by the hub before writing; tokens and recovery codes are stored only as hashes. The rest (server names, IPs, rules, events, audit log) goes to the bucket over HTTPS and **can be read by whoever holds the bucket**, so the bucket must be private and the provider's encryption must be turned on.
- The list of who may approve sits in the signer, not in the copy, so editing the copy cannot add a passkey.
- Each hub pushes to its own path, so an old hub that comes back cannot overwrite the new hub's copy. Turn on versioning and delete protection on the bucket if the provider offers it. The hub's token has no permission to delete old versions.
- Keep point-in-time restore copies for 14 days. Weekly copies for 3 months use the bucket's lifecycle rules.
- The standby hub restores the newest copy every minute and checks its integrity. If it is more than 5 minutes behind, it alerts.

**Keys**

- Each hub has its **own** signer key and SSH CA; agents trust both. Keys are not copied between the two machines, and each hub can be revoked on its own.
- Passkeys use a shared parent domain reserved for Warden, for example `warden.example.com`, with the two hubs at `a.` and `b.`. This way passkeys can be used to sign in to both.
- Database encryption key: each hub keeps one copy, plus a recovery copy that the Owner stores offline.

**Switching over**

The agent always keeps one extra light connection to the standby hub, which only sends heartbeats and receives status questions. The standby hub cannot issue commands until there is a term.

1. If the standby hub has not heard from the primary hub for 60 seconds, it asks the agents whether they can still see the primary hub.
2. If most of them cannot either, it sends a "Primary hub is dead" alert, with a takeover button.
3. The Owner opens the standby hub and confirms with a passkey.
4. The standby hub takes a **term number** higher than the old one. Agents refuse every command with a lower number.
5. If the old hub comes back and sees a higher number, it switches to read-only by itself. It does not try to take back control.
6. The UI shows the window of data that may have been lost. Agents resend the events held in their buffers; the hub removes duplicates by ID.

Because a few final seconds may be lost, the new hub reads back the rules actually running on each agent before it allows firewall changes.

**Targets**

| | Target |
|---|---|
| Detect that the hub is dead | ≤ 2 minutes |
| Switch to the standby hub, counted from the click | ≤ 2 minutes |
| Total time someone must be on call | ≤ 15 minutes |
| Loss of configuration and incident data | ≤ 10 seconds |
| Loss of chart data | ≤ 24 hours |
| Rebuild from S3 when both hubs are lost | ≤ 60 minutes |

The standby hub is optional. With only one hub the system still runs, but the UI warns, and the recovery time is the last row of the table.

### 13.4 Alerts must not die with the hub

- The standby hub can send Telegram and email messages by itself. If an agent has lost the primary hub for more than 60 seconds, it sends a **critical** event to the standby hub.
- The primary hub sends a heartbeat every minute to an external checking service. That service raises an alert when both hubs fall silent together.
- Critical alerts go through at least two channels. If a send fails, it is retried and the channel is switched.
- Every week, a test message is sent. If it cannot be sent, the UI shows it in red.
- Before reporting "server dead", the two hubs compare notes. If only one side cannot see the server, the alert says "lost connection to the hub", not "dead".

### 13.5 A durable agent

**Does not harm the server**

- Limited by systemd: at most 150 MB of RAM, at most 10% of one core's CPU, lower priority than the apps.
- Data on disk at most 200 MB. When free disk space drops below 5%, it stops writing and keeps only critical events.
- Each module runs separately. A module that keeps failing is switched off by itself and reported, without taking the whole agent down.
- If eBPF cannot be loaded, it falls back to reading `/proc`.

**Recovers by itself**

- systemd starts it again, and restarts it when it hangs (`WatchdogSec`).
- Dies 3 times within 5 minutes: enters **safe mode**, keeping only the hub connection, the firewall and error reporting.
- Reconnects to the hub with increasing, randomised waiting times, so that 50 agents do not all come back at the same moment.
- Certificates last 30 days and are renewed from day 10. A hub that is dead for 2 weeks does not cause expiry. When a certificate does expire, there is an enrollment procedure again, and the firewall stays as it is.
- If the clock is off by more than 30 seconds, an alert is raised, because it affects commands with expiry times.

**Firewall after reboot**

- A separate systemd service loads the **last confirmed** firewall rules before the network comes up. It needs no agent or hub.
- If loading fails, the previous rules are used. If that also fails, the emergency set is used: SSH from admin addresses and Coolify, plus the web ports that are currently public.
- A change that has not been confirmed with **Keep changes** is never loaded after a reboot.

### 13.6 Updates that do not crash things

- The agent updates in batches: 1 server trial for 30 minutes, then 25%, then the rest. If the failure rate rises, it stops.
- The old binary is kept. A new version that cannot reach the hub within 2 minutes rolls back by itself.
- Update the standby hub first, check it, then the primary hub.
- Take a copy of `core.db` before changing the database structure. The new version must be able to read the data of the version just before it.
- Do not update the agent and change the firewall at the same time.
- OS patches and reboots: do not do two servers in the same group at the same time; check the health of the apps, then move on to the next machine.

### 13.7 Uptime of the apps themselves

A durable Warden does not make the apps durable. Warden **checks and reminds**; the backup work lives in the apps, the databases and Coolify.

| Part | What is needed | What Warden checks |
|---|---|---|
| Web/app | At least 2 servers, from different providers if possible, with a load balancer that runs health checks | A group with only 1 server raises a warning |
| Database | 1 primary, 1 replica on another machine, backups kept off-site | Replica lag, backup age |
| Backups | 3 copies, 2 places, 1 copy with another provider | More than 26 hours without a new copy; no restore tested in 30 days |
| Coolify | Configuration and SSH keys backed up off-site. Deployed apps keep running when Coolify dies | Coolify is alive, age of the latest backup |
| DNS, SSL | Lower the TTL before a switch is needed; SSL renews automatically | Certificate has less than 14 days left |

- The **Readiness** screen shows single points of failure for each group, with how to fix them.
- Warden **does not automatically switch the primary database** at the stages that exist now. A wrong switch easily creates two primaries and loses data; use a dedicated tool for each database.

### 13.8 Drills

| Drill | Frequency | Passes when |
|---|---|---|
| Restore `core.db` to a temporary machine | Automatic, every day | Opens, all tables present, lag under 5 minutes |
| Switch to the standby hub | Every quarter, with a button in the UI | Meets the targets in 13.3 |
| Abruptly stop the hub, agent, CrowdSec | Every release | No interruption to the apps; new brute force is still blocked |
| The old hub comes back after a switch | Every release | Every command it sends is refused |
| Reboot while the network to the hub is down | Every release | The firewall is correct from the start |
| Full disk, out of RAM, 30% of packets lost | Every release | The agent stays within its limits; the apps are not affected |
| Rebuild from S3 when both hubs are lost | Every 6 months | ≤ 60 minutes |

## 14. Code structure

```
cmd/            warden-hub, warden-signer, warden-agent
proto/          protocol between hub and agent
internal/
  agent/        collect, firewall, mesh, watch, respond, buffer
  hub/          api, store, policy, detect, incident, alert, mcp
  signer/       webauthn, ssh CA, command signing
  adapters/     crowdsec, coolify, cloudflare
  ha/           replication, standby hub, takeover
web/            React
deploy/         install scripts, systemd units
test/           VM tests, attack simulations
```

- `policy` is pure code: it takes the policy and returns the rules for each server. It does not call the system, which makes it easy to test.
- Each detection rule is a file with an ID and a level, with a correct example and an incorrect example for automatic testing.
- The hub is installed with one script or Docker Compose. The agent is a binary plus systemd, and does not run in Docker.

## 15. Roadmap

Each stage can be used on its own. A stage is not started until the previous stage's conditions are met.

### Stage 0: risk spike

Done on a test VM; the code can be thrown away.

- A `prerouting` rule blocks Docker-published ports while Coolify still deploys and issues SSL normally.
- Rollback works when the agent is killed midway, and the firewall is correct after a reboot even without a hub.
- Measure the RAM and CPU of a sample agent, and CrowdSec running with its LAPI on each server.
- Compare the speed, latency and MTU of the IP path and the WireGuard path, from inside a container.

**Done when:** all four have measured results. If the `prerouting` approach fails, switch to the `DOCKER-USER` chain.

### Stage 1: see

The hub and the agent with resource limits and self-recovery, replicating `core.db` to S3, restore tests, external heartbeat checks, adding servers, metrics, Telegram alerts, detecting unknown logins, changed files and cron jobs, passkey sign-in.

**Done when:** it has run for 7 days on 2 real servers, with fewer than 3 false alerts per day, within the RAM and CPU budget. The hub can be rebuilt from S3 within 60 minutes.

### Stage 2a: protect

Built in this order: signer, firewall in the UI with IP paths, rollback, CrowdSec and the shared ban list, then WireGuard and path switching. Includes the firewall after reboot, batch updates and the standby hub.

**Done when:** a rule that deliberately locks us out is applied 20 times, and all 20 recover by themselves. Brute force is blocked on every server within 15 seconds; when the hub is off, an attacked server still blocks by itself. A switch to the standby hub meets the targets, and the old hub can no longer issue commands. A Postgres rule can be moved from IP to WireGuard and back without the app losing its connection, apart from the restart itself.

### Stage 2b: easier to use and respond

Firewall suggestions from real traffic, dry run on old data, the isolate-server button, intrusion traps, the timeline of changes. Traffic observation and change recording are switched on quietly from stage 1, so that data is already available.

**Done when:**

- On 2 real servers, the suggested rule set does not block any needed connection in the 7 days after it is turned on.
- A test server that is isolated cannot reach the Internet or other machines, including from containers, and even when the rule on itself is removed with root (only the direction towards managed machines is checked).
- All four trap types alert within 10 seconds, and do not raise false alerts for 7 days after the backup tools have been excluded.
- A failure caused by a trial deploy: that deploy is among the first 3 items of "What happened before?".

### Stage 3: AI

MCP at read and propose levels, the approval process, the audit log, the stop button.

**Done when:** a test suite that injects malicious commands into logs does not let the AI exceed any permission.

### Stage 4: advanced

Relay and automatic path switching, the Readiness screen, eBPF, miner scoring, freezing, the web terminal, the Cloudflare defensive mode, MCP at level 3.

**Done when:** a simulated miner is detected and a Coolify build is not reported as a false alarm. Shutting down the relay in use, even with the hub also off, restores the connection within 20 seconds.

**The minimum version worth using for real is the end of stage 2a.** In the meantime, turn on Coolify's Image Scanning, the provider's firewall, and install CrowdSec by hand, because a running server should not have to wait for this tool before it is protected.

## 16. Testing and risks

### Required tests

- Real VMs, not just containers: Ubuntu 22.04, 24.04 and Debian 12, with and without Coolify.
- After each change to the firewall module: check the public app, the database is not public, containers can reach the Internet, SSL renews, SSH from Coolify works.
- Reboot the server, restart Docker, upgrade Coolify: the rules are still correct.
- Simulations: SSH brute force, editing `authorized_keys`, adding cron, a process eating CPU from `/tmp`. No real miner is used.
- A server with its own private network card: a port that is not allowed is still blocked on that card.
- On the same server, both IP rules and WireGuard rules: an allowed source gets in, another source is blocked on both paths.
- Scanning 65,000 ports while traffic is being observed: RAM does not exceed its limit, and no port-opening suggestion is produced.
- Isolating a server with open connections, with containers, after a reboot, and while that server has lost its connection to the hub.
- The hub dies for 24 hours and then comes back. Full disk. Clock skew.

### Biggest risks

| Risk | How it is reduced |
|---|---|
| Locking ourselves out of the server | Section 6.3, and the provider's console is always available |
| Security tool we wrote has a flaw | Little code that runs as root, no shell commands, independent review before stage 2a |
| Too many alerts, nobody reads them | Baselines, grouping incidents, false-alarm thresholds that meet the targets |
| Scope grows too large | Do not redo Coolify's work; follow the stages strictly |
| CrowdSec or Coolify changes behaviour | Pin versions, a separate adapter layer, tests when upgrading |

## 17. Questions to settle

The spec currently assumes the middle column.

| Question | Assumed | What changes if it is different |
|---|---|---|
| How many servers? | Under 50 | Over 200 requires changing SQLite and where metrics are stored |
| Which OS? | Ubuntu 22.04/24.04, Debian 12 | RHEL needs extra SELinux and firewalld testing |
| Do the servers have public IPs? | Yes | A few servers behind NAT use a relay (section 6.5); if most are behind NAT, consider NetBird |
| Is Cloudflare in use yet? | Partly | Decides where IP blocking happens |
| Who uses it? | A small team | Many customers would need the permissions redesigned |
| Do you rent an extra VPS for the standby hub? | Yes, from a different provider | Only one hub: restore from S3, target 60 minutes |
| Will the source code be open? | Not decided | Affects the license and how it is released |

## 18. What has not been verified

- The nftables rules in section 6.2 have not been run. The order of conntrack (-200), mangle (-150) and DNAT (-100) matches the constants in the `google/nftables` library, but how the chains combine with Docker's rules needs to be confirmed in stage 0.
- The RAM and CPU figures in section 2 are targets.
- The scores in section 7.4 are a starting point and need adjusting with real data.
- The standby hub reading continuously from Litestream, and the passkeys shared by the two hubs, have not been tested.
- nftables dynamic sets for recording traffic, and `fanotify` for trap files inside containers, have not been tested.
- Whether Coolify's webhook includes the commit and the person who deployed has not been checked; if not, add it through the API or Docker events.
- The RAM of CrowdSec with its full LAPI on each server has not been measured.
- The behaviour of the cgroup freezer with Coolify's containers has not been tested.
- ASN (network provider) lookup is not done, and is not part of the first version: the login rule only compares IP addresses, not network providers.

## 19. Sources

- [Coolify: firewall](https://coolify.io/docs/core/infrastructure/servers/firewall), [Image Scanning](https://coolify.io/docs/core/security/image-scanning)
- [Coolify: notification webhook](https://coolify.io/docs/core/notifications/channels/webhook/setup), [payload](https://coolify.io/docs/core/notifications/channels/webhook/payload-reference)
- [Docker: packet filtering and ufw](https://docs.docker.com/engine/network/packet-filtering-firewalls/)
- [CrowdSec: system requirements](https://docs.crowdsec.net/u/getting_started/intro/), [multiple servers](https://docs.crowdsec.net/u/user_guides/multiserver_setup), [centralised allowlists](https://docs.crowdsec.net/docs/next/local_api/centralized_allowlists)
- [Litestream: how it works](https://litestream.io/how-it-works/), [tips and data loss window](https://litestream.io/tips/), [LiteFS (archived)](https://github.com/superfly/litefs)
- [CrowdSec plugin for Traefik](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin)
- [MCP: authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization), [Go SDK](https://github.com/modelcontextprotocol/go-sdk)
- [google/nftables](https://github.com/google/nftables), [wgctrl-go](https://github.com/WireGuard/wgctrl-go), [cilium/ebpf](https://github.com/cilium/ebpf)
- [Linux: cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [Wazuh: hardware requirements](https://documentation.wazuh.com/current/quickstart.html)
