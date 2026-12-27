# Warden

Manage and protect a small group of Linux servers from one web page. It runs alongside Coolify.

> **Not ready for production.** Warden has only been tested in an Ubuntu 24.04 (arm64) virtual machine. It has not been tried on a real VPS, on a server running a real Coolify, on amd64, or on Ubuntu 22.04 or Debian 12. Start with a spare VPS, in observe mode.

## What Warden does

- **Monitoring:** CPU, RAM, disk, containers, a timeline of changes; an SSH terminal in the browser.
- **Central firewall:** choose which ports are open, and to which server or IP; connect servers from different providers over IP or WireGuard. A change that is not kept within 60 seconds rolls back by itself.
- **Intrusion detection:** unknown logins, changed files, unknown jobs, crypto miners, traps.
- **Attack blocking:** brute force and bots through CrowdSec, connection limits. It does not stop a DDoS that saturates the bandwidth.
- **MCP for AI:** the AI reads and proposes; dangerous actions always need your approval with a passkey.

Design reasons and limits: [SPEC.md](SPEC.md).

## Components

| Program | Where it runs | Job |
|---|---|---|
| `warden-hub` | Its own VPS | Web UI, database, alerts, MCP |
| `warden-signer` | Same hub, another user | Holds the approval keys, signs only with a passkey |
| `warden-agent` | Every server, under systemd | Collects, detects, applies the firewall |
| `warden-fw` | Every server | Reloads the firewall at startup and when it must roll back |

## Documentation

- [Install](docs/install.md)
- [Operations: backup, standby hub, incidents](docs/operations.md)
- [Connect AI through MCP](docs/mcp.md)
- [Architecture](docs/architecture.md) and [API](docs/api.md)
- [Code rules](AGENTS.md)

## Development

Requires Go 1.26, Node and pnpm.

```sh
make web     # build the UI
make check   # format, vet, test
make build   # output to dist/
```

Tests that need Linux and root are in `test/lab`. Run them on a virtual machine that you throw away afterwards.
