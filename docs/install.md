# Installing Warden

## 1. Create the release

Only for the script; with Docker, go to [the Docker section](#use-docker-instead-of-the-script). Do this once, on a machine that **is not the hub**:

```sh
go run ./deploy/release keygen ~/warden-key     # keep release.key offline; if it is lost, updates cannot be signed
make web
VERSION=0.1.0 RELEASE_PUBKEY=~/warden-key/release.pub REQUIRE_ALL=1 deploy/release/build.sh dist/release
go run ./deploy/release sign -key ~/warden-key/release.key -version 0.1.0 dist/release
go run ./deploy/release verify -pub ~/warden-key/release.pub dist/release
```

The same source code, Go version and `VERSION` give an identical binary, so you can rebuild it to check against `dist/release.SHA256SUMS`.

## 2. Install the hub

The hub runs on its own VPS (not shared with Coolify): Ubuntu 22.04/24.04 or Debian 12, 2 vCPU, 2 GB RAM. The DNS name `a.warden.example.com` points to it; open ports 80, 443, 8443 and 8444.

Copy the whole `dist/release` directory to the hub and run:

```sh
sudo sh install-hub.sh --release-dir . --domain a.warden.example.com --rp-id warden.example.com
```

`--rp-id` is the shared parent domain for the passkeys of both hubs. **Changing it later loses all passkeys.** Add `--admin-cidrs "YOUR-IP"` so the firewall never locks out SSH from the admin addresses.

This script comes from the release directory itself, so run `verify` as in step 1 before copying it.

TLS:

| `--tls` | Use when |
|---|---|
| `acme` (default) | Caddy obtains a public certificate by itself; ports 80 and 443 must be open |
| `files --cert F --key F` | You have your own certificate. Machines that install the agent must trust its CA, or `curl` will refuse it |
| `internal` | Testing only |

At the end, the script prints a **setup code** (valid for 24 hours, single use). Right after that:

1. Copy `/etc/warden-hub/master-key` and `/etc/warden-signer/master-key` and keep them offline.
2. Back up `/var/lib/warden-signer` and `/var/lib/warden-hub` (see [operations.md](operations.md#backup-and-restore)).

The keys live in a file that only root can read; systemd loads them with `LoadCredential`. On systemd 250 or later you can encrypt them with `systemd-creds encrypt` and switch to `LoadCredentialEncrypted`; Ubuntu 22.04 does not support it yet.

### Use Docker instead of the script

`docker-compose.yaml` at the root of the repository runs two containers, the hub and the signer, both built from source. The same file works in Coolify and with plain Docker Compose. The settings are in `.env.example`. Open ports 8443 and 8444 for the agents, and 443 for the UI.

**With Coolify**

1. Create an application from the repository with the build pack **Docker Compose**, base directory `/` and Compose location `/docker-compose.yaml`.
2. Set `WARDEN_PUBLIC_URL` (`https://a.warden.example.com`) and `WARDEN_RP_ID` (`warden.example.com`) under Environment Variables.
3. Set the domain of the `hub` service to `https://a.warden.example.com:8480`. The `:8480` is the port inside the container; people still open the address without it. Coolify's proxy obtains and renews the certificate. The `signer` service gets no domain.
4. Deploy, and read the setup code in the logs of `signer`.

Whoever controls Coolify, or root on that server, controls this hub. If that server goes down, so does the hub. For a hub that must survive an attack on Coolify, use a separate VPS.

**With plain Docker Compose**

Without a proxy the hub serves HTTPS itself, so you bring the certificate, for example from `certbot certonly --standalone -d a.warden.example.com` (needs port 80 for a moment):

```sh
cp .env.example .env     # fill it in, and uncomment the lines for running without a proxy
mkdir -p tls
sudo install -o 990 -m 0400 /etc/letsencrypt/live/a.warden.example.com/fullchain.pem tls/cert.pem
sudo install -o 990 -m 0400 /etc/letsencrypt/live/a.warden.example.com/privkey.pem tls/key.pem
docker compose up -d --build
docker compose logs signer     # shows the setup code
```

The hub reads the certificate at start: after each renewal copy both files again and run `docker compose restart hub`. A certbot `--deploy-hook` can do this. If the certificate expires, nobody can sign in.

**In both cases**

- The setup code is valid for 24 hours. Until there is an owner, every restart of `signer` prints a new one.
- The master keys are created on the first start, in the volumes `hub-key` and `signer-key`. Keep offline copies: without them the state cannot be decrypted. Never delete the volumes of a hub in use.
- **The agent release is built in.** The `signer` container signs it at every start with a key it made on the first start, in the volume `signer-key`; section 1 is not needed. The signer has no network and the hub cannot read the key, but root on that server can, and could then sign an update every agent accepts. To rule that out, use the script with an offline key.
- To offer agents an update, raise the number in `VERSION`, deploy, and start the update on the server's page.
- **Behind Cloudflare, including Cloudflare Tunnel:** the UI works, agents do not, because they need their own TLS connection on ports 8443 and 8444. Give them a second name that is **DNS only** (grey cloud) with an A record to the server, and set `WARDEN_AGENT_URL=https://agents.example.com:8443`. An IP address works too, but then every agent has to be enrolled again if it changes.
- Ports are published **on IPv4 only**. Over IPv6, Docker's userland proxy replaces the source address with the gateway (measured on Linux). Do not add an AAAA record for the hub.
- **No** replication or standby hub yet (the image does not include Litestream).

## 3. First sign-in

Open `https://a.warden.example.com`, enter the setup code, choose a name and register a passkey. The UI shows **8 one-time recovery codes**: write them down and keep them off your computer. Register a second passkey as well (a hardware key or another phone).

If the setup code expires unused, see [operations.md](operations.md#lost-passkey).

## 4. Add a server

In the UI, click **Add server**, then run the command it shows on that server:

```sh
curl -fsSL https://a.warden.example.com/install.sh | sudo sh -s -- --token ... --ca-fingerprint ...
```

The server can run any Linux with systemd, on x86-64 or ARM64, with OpenSSL 3 and nftables in the kernel. That covers Ubuntu 22.04+, Debian 12+, Fedora, RHEL/Rocky/Alma 9+, openSUSE and Arch. Alpine (no systemd) and RHEL 8 or Debian 11 (OpenSSL 1.1) do not work.

The script checks the release signature, installs the agent and `warden-fw`, enrolls the server, adds the file `sshd_config.d/60-warden.conf`, and installs CrowdSec. It can be run again. The server starts in **observe** mode.

Things to know:

- **The token** sits in the argument list of `sudo` until the script finishes, and `sudo` writes the whole command to `auth.log`. The token works once, expires after 15 minutes, and is used at once during enrollment.
- **`curl ... | sudo sh` trusts the hub at that moment.** The script runs as root and is whatever the hub returns; its signature check runs inside the script, so this does not protect against a hub that has been taken over. For important machines, use the method below.
- **The CrowdSec apt key** is not checked against a fingerprint, because CrowdSec's official documentation does not publish one. Trust rests only on HTTPS to `packagecloud.io`.
- If sshd already has `TrustedUserCAKeys` or `AuthorizedPrincipalsFile`, the script **skips the web terminal** and says so. `authorized_keys` is never changed. The file Warden adds sets `LogLevel VERBOSE`.
- If ufw or firewalld is on, the script only warns: a port must be allowed by both. Fedora and RHEL turn firewalld on by default.
- **CrowdSec** comes from its own apt or rpm repository. Where there is no package, as on Arch, the script goes on without it: the firewall and the watching work, but attackers are not blocked by themselves. With `--no-crowdsec-sharing` it is installed only on Debian and Ubuntu.
- If port 8080 is already used by an app, CrowdSec moves to 8180 or higher and listens on loopback only.

### Install without trusting the hub

You need `release.pub`, taken from the signing machine (not from the hub), and OpenSSL 3. On the server:

```sh
for f in MANIFEST MANIFEST.sig install-agent.sh; do
  curl -fsSLO https://a.warden.example.com/release/$f
done
openssl pkeyutl -verify -pubin -inkey release.pub -rawin -in MANIFEST -sigfile MANIFEST.sig
sed -n 2p MANIFEST                                   # the version you want to install
grep '  install-agent.sh$' MANIFEST | sha256sum -c -
```

Run the script only if both the signature (`Signature Verified Successfully`) and the checksum (`install-agent.sh: OK`) are correct. Write the token (taken from the command the UI shows) to a file with mode 0600, then:

```sh
sudo sh install-agent.sh --hub https://a.warden.example.com \
  --token-file ./token --ca-fingerprint ...
rm token
```

This way the token is not in the argument list of `sudo`. The script you checked carries your public key, so every file it downloads next from the hub must have a valid signature. Two things remain: the hub can still give a server that installs for the first time an **old** release with a real signature (see the `release ... verified` line), and `--ca-fingerprint` comes from the UI, so the server still enrolls with that hub. The files can also be copied straight from the signing machine instead of being downloaded from the hub.

### What CrowdSec does on your server

**Data sharing.** By default, the CrowdSec package registers itself with CrowdSec's central server (Central API) during installation, without asking: the server sends the IPs it detects attacking, with the scenario names, and receives the community block list. Warden keeps this default. To opt out, add `--no-crowdsec-sharing` to the end of the install command:

```sh
curl -fsSL https://a.warden.example.com/install.sh | sudo sh -s -- --token ... --ca-fingerprint ... --no-crowdsec-sharing
```

This flag only works when the install script itself installs CrowdSec. To turn sharing off on a server that already has CrowdSec:

```sh
sudo truncate -s 0 /etc/crowdsec/online_api_credentials.yaml
sudo systemctl restart crowdsec
sudo cscli decisions delete --all   # remove the community bans already downloaded
```

Even without sharing, CrowdSec downloads rules from its hub when it is installed and **every day** after that (`crowdsec-hubupdate.timer`).

**Collections it adds by itself.** Besides `sshd`, `traefik` and the two AppSec sets, the package detects the server and installs the matching collections (`linux`, `whitelist-good-actors`, ...). One of them ignores private-network IPs: attacks from internal IPs are not blocked.

**Loopback ports.** Besides the Local API, CrowdSec opens `127.0.0.1:6060` (metrics) and `127.0.0.1:6092` (pprof).

**Resources** (measured on an arm64 virtual machine, low log volume): the package takes about 320 MB of disk; RAM 125–140 MB (including cache: 150–165 MB when idle, up to 230 MB when 50 IPs are brute-forcing passwords); CPU 0.1% of a core when idle, about 2% under brute force. Keep at least 250 MB of RAM free for CrowdSec.

**AppSec** is off by default. **Log only** mode blocks nothing, even IPs that match several rules. **Block** mode returns 403, and an IP that matches two different rules within 60 seconds is blocked outright at the firewall for 4 hours. How to attach it to Traefik: [operations.md](operations.md#enable-appsec-with-coolifys-traefik).

## 5. Standby hub

See [operations.md](operations.md#standby-hub). Litestream is needed first.
