# Warden

![Warden overview: every server on one map, with its load, firewall state and open incidents](docs/images/overview.png)

## What is Warden?

Warden is a self-hosted control room for your own VPSs. You install one hub and a small agent on each server, and then everything happens in the web UI: watching the servers, setting the firewall, letting servers talk to each other, and dealing with break-ins. It does not deploy apps and is not tied to any deploy tool: it sits next to whatever you use, or none.

It is made of four programs written in Go:

| Program | Runs on | Job |
|---|---|---|
| `warden-hub` | Its own VPS | Web UI, database, alerts, MCP server |
| `warden-signer` | Same VPS, separate user | Holds the approval keys and signs only after a passkey check |
| `warden-agent` | Every server | Collects data, detects intrusions, applies the firewall |
| `warden-fw` | Every server | Loads the firewall at boot and rolls back a change you did not keep |

Warden builds on proven tools rather than replacing them: nftables for the firewall, WireGuard for private links, CrowdSec for brute-force detection and Litestream for replication.

## Key features

- **Monitoring.** CPU, memory, disk, network, containers and processes, with a timeline of what changed and when.
- **SSH in the browser.** Each session is approved with a passkey and uses a short-lived certificate.
- **One firewall for all servers.** Pick who may reach which port, by server, group or IP. Preview what a change would block. If you do not keep it within 60 seconds, it rolls back by itself.
- **Private links between servers.** Connect servers from different providers by IP or over WireGuard, directly or through relays you choose.
- **Intrusion detection.** Unknown logins, changed files, new scheduled jobs, crypto miners and trap files, gathered into one incident with its history.
- **Attack blocking.** An address banned on one server is banned on all of them. This stops brute force and bots, not a DDoS that fills your bandwidth.
- **Isolation.** Cut a compromised server off from everything except the hub and your admin addresses.
- **AI through MCP.** An AI agent can read data and make proposals. Dangerous actions always wait for your passkey.
- **Standby hub.** A second hub keeps a copy and can take over when the first one dies.

## Screenshots

| | |
|---|---|
| **Server detail**<br>![Charts and health of one server](docs/images/server.png) | **Firewall**<br>![Firewall rules between groups, with the path of each](docs/images/firewall.png) |
| **Incident**<br>![An incident with what happened before it](docs/images/incident.png) | **Connections**<br>![Which servers reach each other, and how](docs/images/connections.png) |

![Proposals waiting for approval](docs/images/approvals.png)

*The screenshots use sample data.*

## Get started

**Try the UI with sample data.** You need Node and Bun:

```sh
bun install --cwd web
bun run --cwd web dev
bun run --cwd web check   # lint, types and format
```

**Install it for real.** You need Go 1.26, Node and Bun on your computer, and a VPS for the hub with Ubuntu 22.04/24.04 or Debian 12.

1. Build and sign a release, as described in [step 1 of the install guide](docs/install.md#1-create-the-release).
2. Copy the release to the hub's VPS and install it:

   ```sh
   sudo sh install-hub.sh --release-dir . --domain a.warden.example.com --rp-id warden.example.com
   ```

3. Open the hub's address, enter the setup code the script printed, and register a passkey.
4. Click **Add server** and run the command it shows on each server. A new server starts in observe mode: it reports, and blocks nothing until you turn enforcement on.

## Resources

- [Install guide](docs/install.md)
- [Operations](docs/operations.md): backup, standby hub, lost passkey, getting back into a locked server
- [Connect an AI agent through MCP](docs/mcp.md)
- [Architecture](docs/architecture.md) and [HTTP API](docs/api.md)
- [Specification](SPEC.md): design reasons and limits
- [Contributing rules](AGENTS.md). Run `make check` before sending a change; tests that need Linux and root are in `test/lab`
