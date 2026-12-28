# Operating Warden

## Backup and restore

| What to keep | Where | If it is lost |
|---|---|---|
| `core.db` | `/var/lib/warden-hub`, replicated by Litestream | Loss of configuration, incidents, audit log |
| The hub's CA and keys | `/var/lib/warden-hub` | Every server must be enrolled again |
| Signer state | `/var/lib/warden-signer` | Every server must be enrolled again |
| The two `master-key` files | `/etc/warden-hub`, `/etc/warden-signer`; an offline copy | The two items above cannot be decrypted |
| `release.key` | Offline; with Docker, in the volume `signer-key` | Agents do not receive new updates |

Litestream only replicates `core.db`. After installation, and after every passkey is added or removed:

```sh
sudo tar -C /var/lib -czf warden-keys.tgz warden-signer warden-hub --exclude='*.db*'
```

Keep this file as you would keep a key.

`metrics.db` only needs a backup once a day.

### Turn on Litestream

Use **Litestream 0.5.x** only (install the `.deb` package from the release page, and check its checksum).

Litestream 0.5 **does not encrypt before uploading** (SPEC 13.3): the hub encrypts each secret field, command content and trap locations; the rest (server names, IPs, rules, events, audit log) **can be read by whoever holds the bucket**. Use a private bucket and turn on the provider's encryption.

1. Copy `litestream.yml` from the release, fill in the bucket and endpoint, and keep `path: "hub-a"` (each hub gets its own path).
2. Create two files, one value each, with mode 0600: the S3 key ID and secret.
3. Run the installer again:
   ```sh
   sudo sh install-hub.sh --release-dir . --domain a.warden.example.com --rp-id warden.example.com \
     --replica-config litestream.yml --replica-key-id ./s3-id --replica-secret ./s3-secret
   ```
4. Delete the two temporary files. Check with `journalctl -u litestream`, and the **Readiness** page in the UI.

Turn on versioning and delete protection for the bucket. The hub's token must not be allowed to delete old versions. Keep weekly copies for 3 months with a bucket lifecycle rule.

### Restore

```sh
sudo systemctl stop warden-hub litestream
sudo mv /var/lib/warden-hub/core.db /var/lib/warden-hub/core.db.broken
sudo rm -f /var/lib/warden-hub/core.db-wal /var/lib/warden-hub/core.db-shm
sudo sh -c 'set -a; . /etc/warden-hub/litestream.env; \
  litestream restore -config /etc/warden-hub/litestream.yml /var/lib/warden-hub/core.db'
sudo chown warden:warden /var/lib/warden-hub/core.db
sudo systemctl start warden-hub litestream
```

Local backup, without S3: `warden-hub backup -out /path/to/new/dir -config /etc/warden-hub/hub.env` (run as the `warden` user).

To rebuild a new hub: run `install-hub.sh`, stop `warden-hub` and `warden-signer`, copy back both `master-key` files, `/var/lib/warden-signer` and `/var/lib/warden-hub` (the hub's CA and keys), restore `core.db`, then start. Test a restore at least once a month: a backup that has never been tested is treated as no backup.

## Standby hub

> Run in a virtual machine: two real hubs, Litestream 0.5.21, simulated S3.

You need: a second VPS **from a different provider**, the primary hub with Litestream turned on, and the **same** `--rp-id`.

1. Move these from the primary hub to the standby hub, over a channel you trust (for example `scp` from your own machine):
   - `/var/lib/warden-hub/peer.json` (not secret)
   - `/etc/warden-hub/master-key`, renamed `primary-master-key`. **Secret**: do not paste it into a chat, do not send it by email, and delete the temporary copy after installation.
2. On the standby hub, prepare `litestream.yml` pointing to **the primary hub's replica** (`path: "hub-a"`) and the two S3 key files (use a read-only token if you can):
   ```sh
   sudo sh install-hub.sh --release-dir . --domain b.warden.example.com --rp-id warden.example.com \
     --standby --peer ./peer.json --peer-master-key ./primary-master-key \
     --replica-config litestream.yml --replica-key-id ./s3-id --replica-secret ./s3-secret
   ```
3. The script prints the standby hub's setup code. Its signer has its **own** list of passkeys: open `https://b.warden.example.com` and register a passkey for the Owner right away.
4. Copy `/var/lib/warden-hub/peer.json` from the standby hub back to the primary hub, then run the primary hub's installer again with `--peer ./peer-b.json`. The warning `cannot tell whether the other hub writes to the same replica path` is normal at this point: the standby hub has not written anything yet.
5. On the primary hub, open the **Readiness** page, check that the standby hub is listed, then click the button for the servers that should trust this hub and approve it with a passkey. Compare the CA fingerprint in the dialog with the fingerprint on the standby hub before approving. A server enrolled **before** step 4 only follows the standby hub after it has received this command; the page names the servers that are still missing.

The standby hub refreshes its copy about once every 5 minutes, and keeps the last copy when the primary hub dies. Figures shown on it (firewall mode, newly added servers) may be a few minutes old; the takeover dialog reads the newest copy.

Do not copy the signer key between the two machines. Protect the standby hub as well as the primary hub: it holds the key that decrypts the primary hub's database.

### The primary hub dies

Until the takeover, the servers keep their firewall and ban list, and the standby hub is read-only.

1. Make sure the old hub is completely switched off.
2. Open the standby hub, and confirm the takeover with a passkey.
3. On the new hub, in `/etc/warden-hub/litestream.yml`, change `path: "hub-a"` to `path: "hub-b"`, and in `/etc/warden-hub/hub.env`, change `WARDEN_ROLE=standby` to `WARDEN_ROLE=primary`. If you skip the second change, **every time the installer runs it will turn backup off**.
4. Create the two S3 key files again, this time with a key that **can write**, run the installer again (it turns on and starts Litestream), then delete the two files:
   ```sh
   sudo sh install-hub.sh --release-dir . --domain b.warden.example.com --rp-id warden.example.com \
     --replica-key-id ./s3-id --replica-secret ./s3-secret
   ```
5. Open the **Readiness** page and check that backup is running. Servers that were switched off during the takeover show as offline and not following this hub. They pick up the takeover if they come back within 24 hours; if one still does not follow, approve the action on that page.

### The old hub comes back

The old hub switches to read-only by itself once it learns of the new term (about half a minute after it starts, during the check), and it cannot give commands to any server. Do not let it keep running like this. To make it a standby hub, copy `peer.json` and `master-key` from the **new** hub (name the key `new-primary-master-key`), prepare `litestream.yml` with `path: "hub-b"` and a read-only S3 key, then on the old hub:

```sh
sudo systemctl disable --now warden-hub litestream
sudo mkdir -m 0700 /root/old-hub && sudo sh -c 'mv /var/lib/warden-hub/core.db* /var/lib/warden-hub/ha.json /root/old-hub/'
sudo sh install-hub.sh --release-dir . --domain a.warden.example.com --rp-id warden.example.com \
  --standby --peer ./peer-b.json --peer-master-key ./new-primary-master-key \
  --replica-config litestream.yml --replica-key-id ./s3-id --replica-secret ./s3-secret
sudo systemctl enable --now warden-hub
```

Keep the CA and keys in `/var/lib/warden-hub` unchanged, so the servers still trust this hub. Delete the temporary key files, and keep `/root/old-hub` until you are sure you no longer need it.

> **Two hubs must never write to the same `path`.** The replica is damaged. Sometimes it can still be restored, but it mixes the data of both hubs, and Litestream reports nothing. Warden can only detect this after it has happened; it cannot prevent it. Also never turn on two hubs as primary at the same time.

If S3 is unreachable for a long time, Litestream keeps the unsent part on the hub's disk, so keep an eye on free space.

## Without Caddy

By default, the hub only listens on `127.0.0.1:8480` and has no permission to open ports below 1024. To have the hub serve port 443 itself: in `hub.env`, set `WARDEN_HTTP_LISTEN=:443`, `WARDEN_TLS_CERT` and `WARDEN_TLS_KEY` (the `warden` group must be able to read them), leave `WARDEN_TRUSTED_PROXY` empty, turn Caddy off, then run `sudo systemctl edit warden-hub`:

```ini
[Service]
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

Running `install-hub.sh` again turns the Caddy configuration and `WARDEN_TRUSTED_PROXY` back on.

## Lost passkey

- **You still have a recovery code:** on the sign-in screen, choose recovery code. The code only allows registering a new passkey.
- **Another person is still an Owner:** they can add a passkey for you again.
- To see who can approve commands:
  ```sh
  sudo systemd-run --pipe --wait -p User=warden-signer -p Group=warden-sock \
    -p LoadCredential=master-key:/etc/warden-signer/master-key /usr/local/bin/warden-signer passkeys
  ```
- **All passkeys and codes are lost:** there is no shortcut, and that is deliberate. You must create a new signer (delete `/var/lib/warden-signer`, run `install-hub.sh` again), then enroll **every** server again.

## Locked out of a server

Get in with a backup SSH key from an admin address, or through **the provider's console**. A firewall change that you have not confirmed with **Keep changes** rolls back by itself after at most 60 seconds, so wait first.

Still cannot get in:

```sh
sudo systemctl stop warden-agent warden-agent-safe
sudo systemctl disable --now warden-fw-boot      # so a reboot does not load the rules again
sudo nft delete table inet warden
sudo nft delete table inet warden_isolate        # only exists while isolated; ignore the error if it is missing
```

Fix the rule in the UI, then run `sudo systemctl enable --now warden-fw-boot warden-agent`. If the server is isolated, lift the isolation in the UI first, or the agent will load the rules again.

## Updates

- **Agent:** build and sign a new release, put it on the hub, then click update in the UI. The agent checks the signature, keeps the old binary, and rolls back by itself if it cannot reach the hub within 2 minutes. You can also run the install command again on the server. The script refuses a release older than the one running, even if the agent has already updated itself (use `--allow-downgrade` to force it). `install-hub.sh` works the same way.
- **Hub:** update the standby hub first, then the primary hub. Back up, then run `install-hub.sh` again with the new release directory.
- Do not update the agent and change the firewall at the same time.

### Signature format

`MANIFEST` is ASCII text with LF line endings:

```
warden-release v1
version 0.1.0
<SHA-256 hex, 64 characters><two spaces><file name>     one line per file, sorted by name
```

`MANIFEST.sig` is the raw 64-byte Ed25519 signature over the exact bytes of `MANIFEST`. The public key is in PEM form (PKCS #8, PKIX). Check it by hand:

```sh
openssl pkeyutl -verify -pubin -inkey release.pub -rawin -in MANIFEST -sigfile MANIFEST.sig
```

The install script uses exactly this `openssl` command: all three supported systems ship OpenSSL 3, whereas a bundled checker program would have nothing to check itself.

## Updating packages, removing keys and jobs

Three actions in the UI change a server after a passkey approval. None of them works while the agent is in safe mode.

- **Install security updates** installs only what the server itself lists as pending, with `apt-get --only-upgrade` (existing configuration files are kept, nothing is removed) or `dnf upgrade --security`. Services may restart and a reboot may be needed. It is refused while a firewall change awaits confirmation or an agent update is in progress. It runs in its own unit, for at most 30 minutes, and goes on if the agent stops; read its output with `journalctl -u warden-update-packages`.
- **Remove an SSH key** takes one key out of a user's `authorized_keys` and `authorized_keys2`. It refuses to leave root without a key to log in with, and refuses files or directories that are symlinks.
- **Remove a scheduled job** moves a cron, at or systemd job file into quarantine. A system unit is stopped and disabled first. It refuses protected units (SSH, Docker, systemd, networking, Warden), `/etc/crontab`, packaged units under `/usr/lib`, and a file that changed since you approved it.

**Older installations:** an agent that updated itself still has the old service file, so removing a job fails with a "read-only file system" or "operation not permitted" error. Run the install command on the server again (see [Updates](#updates)).

### Restore a removed job or key

Everything removed is kept on the server, readable by root only, at most 500 items of each kind. Delete old items by hand when you no longer need them. Uninstalling copies them to `/root/warden-kept`.

A job, in `/var/lib/warden/quarantine/<time>-<id>/`: `meta.json` holds the original path, owner, group and mode (or the link target), and `content` holds the file.

```sh
sudo cat /var/lib/warden/quarantine/<item>/meta.json
sudo install -o <uid> -g <gid> -m <mode> /var/lib/warden/quarantine/<item>/content <original_path>
sudo ln -s <target> <original_path>          # instead, when "type" is "symlink"
sudo systemctl daemon-reload                 # for a unit; then: systemctl enable --now <unit>
```

A key, in `/var/lib/warden/removed-keys/<time>-<id>/`: the files `authorized_keys` and `authorized_keys2` hold the removed lines, and the `.json` next to each names the file they came from.

```sh
sudo sh -c 'cat /var/lib/warden/removed-keys/<item>/authorized_keys >> <path>'
```

Check that the file ends with a newline before appending.

## When the agent enters safe mode

If it crashes 3 times within 5 minutes, systemd runs `warden-agent-safe`: only the firewall, the hub connection and updates remain.

```sh
journalctl -u warden-agent -n 100
sudo systemctl reset-failed warden-agent && sudo systemctl start warden-agent
```

`systemctl restart` also counts toward the limit of 3 crashes; if it is refused, run `reset-failed` first.

## Report deploys to the timeline

This is optional. Any deploy tool, CI pipeline or script can tell the hub that something changed.

1. Put a secret of at least 24 characters in the hub credential `webhook-secret` (`openssl rand -hex 24`) and restart the hub.
2. Name the addresses allowed to call in `WARDEN_WEBHOOK_ADDR` (addresses or CIDRs). The addresses of servers marked “manages the others” are allowed too. The sender must reach the hub from a stable address.
3. Send a `POST` with JSON:

```bash
curl -fsS -X POST https://<hub>/api/v1/hooks/deploy/<secret> -d '{"event":"deployment_success","application_name":"api","commit":"abc123","author":"ci"}'
```

`event` is one of `deployment_success`, `deployment_failed`, `status_changed`, `container_restarted`, `restart_limit_reached`, `server_reachable` or `server_unreachable`. Optional fields: `application_name`, `environment`, `fqdn`, `commit`, `commit_message`, `author`, `deployment_uuid` (a resend with the same body and ID is ignored for 5 minutes).

Coolify users point its webhook notification at `/api/v1/hooks/coolify/<secret>` instead, and may add the Coolify URL and API token in Settings so that commits are filled in. The earlier names `coolify-webhook-secret` and `WARDEN_COOLIFY_ADDR` still work.

## Enable AppSec with Traefik

CrowdSec's AppSec filters web requests, and it is **off by default**. Turn it on in the UI (log only first, block later). Warden does not change Traefik; you do this once, by hand.

In log-only mode, see which requests match the rules with `sudo cscli alerts list --kind waf`. CrowdSec's logs and metrics still say "block" for them, even though the requests are let through. Check these steps against the plugin's page before you start.

1. On the server: `sudo cscli bouncers add traefik`, and keep the key. The UI shows the AppSec address (the IP of `docker0`, port 7422).
2. Add these to Traefik's `command` (in Coolify: Server → Proxy):
   ```
   - '--experimental.plugins.bouncer.modulename=github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin'
   - '--experimental.plugins.bouncer.version=<latest version>'
   ```
3. Add the dynamic configuration:
   ```yaml
   http:
     middlewares:
       crowdsec:
         plugin:
           bouncer:
             enabled: true
             crowdsecMode: appsec
             crowdsecAppsecEnabled: true
             crowdsecAppsecHost: <docker0 IP>:7422
             crowdsecLapiKey: <key from step 1>
             crowdsecAppsecUnreachableBlock: false
             crowdsecAppsecFailureBlock: false
   ```
4. Attach `crowdsec@file` to one app to test, and only then to the `https` entrypoint. Restart the proxy.

The two `...Block: false` lines keep apps running when CrowdSec is down. To turn AppSec off, **remove the middleware first**.

## Uninstall

```sh
sudo warden-uninstall                    # keeps CrowdSec
sudo warden-uninstall --remove-crowdsec
```

This removes the agent, Warden's two nftables tables, `wg-warden`, and the sshd file that was added. Then delete the server in the UI. **This cannot be undone**: trap files that were placed, workloads that are frozen (unfreeze them in the UI first), and Traefik configuration you added yourself.

## What Warden does not protect against

- **A DDoS that saturates the bandwidth:** Warden can only detect it. You need Cloudflare or your provider.
- **Someone who has root on one server:** they can switch off or fool the agent. You are left with the "offline" warning and what was already sent.
- **A hub with root taken over:** agents still refuse strange commands and the rules lock themselves, but that person gets the signer key and the SSH CA, and so can get into every server.
- **Holes in your apps,** CVEs in images, weak app passwords.
- **Backing up app data:** Warden only reminds you; it does not back up.
- **The VPS provider,** or anyone with console access.
- **A leaked `release.key`:** that person can sign a fake update.
