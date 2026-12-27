#!/bin/sh
# Installs a Warden hub (hub, signer, Caddy for TLS) from a signed release
# directory, on Ubuntu 22.04/24.04 or Debian 12. Can be run again.
#
#   sudo sh install-hub.sh --release-dir DIR --domain a.warden.example.com \
#       --rp-id warden.example.com [--tls acme|internal|files --cert F --key F] \
#       [--admin-cidrs "203.0.113.7,198.51.100.0/24"]
#
# The other hub of a pair, and replication (Litestream 0.5, installed by you):
#   --allow-downgrade         accept a release older than the installed one
#   --peer FILE               the other hub's peer.json
#   --replica-config FILE     litestream.yml, filled in
#   --replica-key-id FILE     the two S3 credentials, one value per file
#   --replica-secret FILE
#   --standby                 install as the standby; needs --peer,
#                             --replica-config and --peer-master-key
#   --peer-master-key FILE    the primary's master key, carried by you
#
# --tls acme (default) gets a public certificate: ports 80 and 443 must be
# reachable. internal makes a private CA, for testing. files uses yours.
{
set -eu

RELEASE_PUBKEY="@RELEASE_PUBKEY_BASE64@"
SHARE=/usr/local/share/warden
WORK=/var/lib/warden-hub-install

say() { printf 'warden: %s\n' "$*"; }
die() { printf 'warden: ERROR: %s\n' "$*" >&2; exit 1; }
apt_get() {
	DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confold -q -y "$@" </dev/null
}

# set_env replaces one setting of hub.env and keeps the rest and its mode.
set_env() { # key, value
	{ grep -v "^$1=" /etc/warden-hub/hub.env || true; printf '%s=%s\n' "$1" "$2"; } >$WORK/hub.env
	cat $WORK/hub.env >/etc/warden-hub/hub.env
}

# pair_and_replicate installs what concerns the second hub and the replica.
pair_and_replicate() {
	if [ -n "$PEER" ]; then
		install -o root -g warden -m 0640 "$PEER" /etc/warden-hub/peer.json
		set_env WARDEN_PEER_FILE /etc/warden-hub/peer.json
	fi
	if [ -n "$PEER_KEY" ]; then
		install -o root -g root -m 0600 "$PEER_KEY" /etc/warden-hub/peer-master-key
	fi
	if [ -n "$KEY_ID" ]; then
		install -o root -g root -m 0600 "$KEY_ID" /etc/warden-hub/litestream-access-key-id
		install -o root -g root -m 0600 "$SECRET" /etc/warden-hub/litestream-secret-access-key
		# litestream.service takes them from its environment. printf is built in:
		# neither value is in an argument list.
		(umask 077 && printf 'LITESTREAM_ACCESS_KEY_ID=%s\nLITESTREAM_SECRET_ACCESS_KEY=%s\n' \
			"$(cat "$KEY_ID")" "$(cat "$SECRET")" >/etc/warden-hub/litestream.env)
	fi
	if [ -n "$REPLICA" ]; then
		install -o root -g warden -m 0640 "$REPLICA" /etc/warden-hub/litestream.yml
		set_env WARDEN_REPLICA_CONFIG /etc/warden-hub/litestream.yml
		set_env WARDEN_REPLICA_DB /var/lib/warden-hub/core.db
		set_env WARDEN_LITESTREAM_BINARY /usr/bin/litestream
	fi
	[ $STANDBY = 0 ] || set_env WARDEN_ROLE standby

	# A missing credential file stops a unit, so only those that exist are named.
	install -d -m 0755 /etc/systemd/system/warden-hub.service.d
	{
		echo '# Written by install-hub.sh.'
		echo '[Service]'
		for c in peer-master-key litestream-access-key-id litestream-secret-access-key; do
			[ ! -e "/etc/warden-hub/$c" ] || echo "LoadCredential=$c:/etc/warden-hub/$c"
		done
	} >/etc/systemd/system/warden-hub.service.d/50-warden-credentials.conf
}

# highest_version prints the newest of a recorded version and what a program
# says it is. A self-update replaces the program and leaves the record behind,
# and only the newer of the two may set what counts as a downgrade.
highest_version() { # recorded program
	{
		printf '%s\n' "$1"
		[ ! -x "$2" ] || timeout 10 "$2" version 2>/dev/null </dev/null | head -n 1
	} | grep -xE '[0-9][0-9A-Za-z.+~-]{0,63}' | sort -V | tail -n 1
}

# verify copies the release somewhere only root writes, then checks the copy.
verify() {
	rm -rf /var/lib/warden-hub-install
	install -d -m 0700 $WORK
	cp "$RELEASE_DIR/MANIFEST" "$RELEASE_DIR/MANIFEST.sig" $WORK/
	printf -- '-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n' "$RELEASE_PUBKEY" >$WORK/release.pub
	openssl pkeyutl -verify -pubin -inkey $WORK/release.pub -rawin -in $WORK/MANIFEST -sigfile $WORK/MANIFEST.sig >/dev/null 2>&1 ||
		die "the release signature is wrong: nothing was installed"
	[ "$(head -n 1 $WORK/MANIFEST)" = "warden-release v1" ] || die "unknown release format"
	# The hub also hands this release to agents, so an old one is refused.
	version=$(sed -n '2s/^version \([0-9A-Za-z.+~-]*\)$/\1/p' $WORK/MANIFEST)
	[ -n "$version" ] || die "the release has no version"
	have=$(highest_version "$(sed -n '2s/^version //p' $SHARE/release/MANIFEST 2>/dev/null)" /usr/local/bin/warden-hub)
	if [ -n "$have" ] && [ "$ALLOW_DOWNGRADE" = 0 ]; then
		newest=$(printf '%s\n%s\n' "$have" "$version" | sort -V | tail -n 1)
		[ "$newest" = "$version" ] || die "version $version is older than the installed $have (--allow-downgrade overrides)"
	fi
	for f in $(sed -n 's/^[0-9a-f]\{64\}  \([0-9A-Za-z_-][0-9A-Za-z._-]*\)$/\1/p' $WORK/MANIFEST); do
		cp "$RELEASE_DIR/$f" "$WORK/$f"
		want=$(awk -v f="$f" 'NF == 2 && $2 == f { print $1 }' $WORK/MANIFEST)
		[ "$(sha256sum "$WORK/$f" | cut -d' ' -f1)" = "$want" ] || die "$f does not match the signed manifest"
	done
	for f in "warden-hub-linux-$ARCH" "warden-signer-linux-$ARCH" warden-hub.service warden-signer.service \
		litestream.service litestream.yml Caddyfile install-agent.sh; do
		[ -f "$WORK/$f" ] || die "the release has no file $f"
	done
}

users() {
	getent group warden-sock >/dev/null || groupadd --system warden-sock
	id warden >/dev/null 2>&1 || useradd --system --user-group --home-dir /var/lib/warden-hub --shell /usr/sbin/nologin warden
	id warden-signer >/dev/null 2>&1 || useradd --system --gid warden-sock --home-dir /var/lib/warden-signer --shell /usr/sbin/nologin warden-signer
}

master_key() { # path
	[ -e "$1" ] || (umask 077 && head -c 32 /dev/urandom >"$1")
	chmod 0600 "$1"
}

install_caddy() {
	if ! command -v caddy >/dev/null; then
		[ -z "$(ss -H -ltn '( sport = :443 or sport = :80 )')" ] || die "port 80 or 443 is in use; the hub needs a machine of its own"
		install -d -m 0755 /etc/apt/keyrings
		curl -fsSL --proto '=https' --max-time 60 -o /etc/apt/keyrings/warden-caddy.asc https://dl.cloudsmith.io/public/caddy/stable/gpg.key </dev/null ||
			die "cannot download the Caddy repository key"
		chmod 0644 /etc/apt/keyrings/warden-caddy.asc
		echo 'deb [signed-by=/etc/apt/keyrings/warden-caddy.asc] https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main' >/etc/apt/sources.list.d/warden-caddy.list
		apt_get update
		apt_get install caddy
	fi
	if [ -f /etc/caddy/Caddyfile ] && ! grep -q -e '^# Managed by Warden' -e '^# The Caddyfile is an easy way' /etc/caddy/Caddyfile; then
		die "/etc/caddy/Caddyfile is already in use; add the block of the release's Caddyfile to it yourself"
	fi
}

caddyfile() {
	case $TLS in
	acme) line= ;;
	internal) line='tls internal' ;;
	files)
		install -d -o root -g caddy -m 0750 /etc/caddy/warden
		install -o root -g caddy -m 0640 "$CERT" /etc/caddy/warden/cert.pem
		install -o root -g caddy -m 0640 "$KEY" /etc/caddy/warden/key.pem
		line='tls /etc/caddy/warden/cert.pem /etc/caddy/warden/key.pem'
		;;
	esac
	sed -e "s|@DOMAIN@|$DOMAIN|" -e "s|@TLS@|$line|" $WORK/Caddyfile >$WORK/Caddyfile.out
	caddy validate --adapter caddyfile --config $WORK/Caddyfile.out >/dev/null 2>&1 || die "Caddy rejects the configuration"
	install -m 0644 $WORK/Caddyfile.out /etc/caddy/Caddyfile
}

publish() {
	install -d -m 0755 $SHARE $SHARE/release
	for f in "$WORK"/*; do
		case ${f##*/} in
		release.pub | Caddyfile.out) ;;
		*) install -m 0644 "$f" "$SHARE/release/${f##*/}" ;;
		esac
	done
}

main() {
	umask 022
	RELEASE_DIR= DOMAIN= RP_ID= TLS=acme CERT= KEY= ADMIN_CIDRS=
	STANDBY=0 ALLOW_DOWNGRADE=0 PEER= PEER_KEY= REPLICA= KEY_ID= SECRET=
	while [ $# -gt 0 ]; do
		if [ "$1" = --allow-downgrade ]; then
			ALLOW_DOWNGRADE=1
			shift
			continue
		fi
		if [ "$1" = --standby ]; then
			STANDBY=1
			shift
			continue
		fi
		[ $# -ge 2 ] || die "$1 needs a value"
		case $1 in
		--release-dir) RELEASE_DIR=$2 ;;
		--domain) DOMAIN=$2 ;;
		--rp-id) RP_ID=$2 ;;
		--tls) TLS=$2 ;;
		--cert) CERT=$2 ;;
		--key) KEY=$2 ;;
		--admin-cidrs) ADMIN_CIDRS=$2 ;;
		--peer) PEER=$2 ;;
		--peer-master-key) PEER_KEY=$2 ;;
		--replica-config) REPLICA=$2 ;;
		--replica-key-id) KEY_ID=$2 ;;
		--replica-secret) SECRET=$2 ;;
		*) die "unknown argument $1" ;;
		esac
		shift 2
	done
	[ "$(id -u)" = 0 ] || die "run as root"
	# shellcheck disable=SC1091
	os=$(. /etc/os-release && printf '%s %s' "${ID:-}" "${VERSION_ID:-}")
	case $os in "ubuntu 22.04" | "ubuntu 24.04" | "debian 12") ;; *) die "unsupported system: $os" ;; esac
	case $(uname -m) in x86_64) ARCH=amd64 ;; aarch64 | arm64) ARCH=arm64 ;; *) die "unsupported processor" ;; esac
	case $RELEASE_PUBKEY in "" | @*) die "this script has no release key: use the one from a signed release" ;; esac
	[ -d "$RELEASE_DIR" ] || die "--release-dir is required"
	[ -n "$DOMAIN" ] || die "--domain is required"
	RP_ID=${RP_ID:-$DOMAIN}
	case $DOMAIN$RP_ID in *[!a-z0-9.-]*) die "--domain and --rp-id are lower case host names" ;; esac
	case $DOMAIN in "$RP_ID" | *".$RP_ID") ;; *) die "--rp-id must be the domain or a parent of it" ;; esac
	case $ADMIN_CIDRS in *[!0-9a-fA-F.:/,]*) die "--admin-cidrs is a comma separated list of addresses and CIDRs" ;; esac
	case $TLS in
	acme | internal) ;;
	files) [ -f "$CERT" ] && [ -f "$KEY" ] || die "--tls files needs --cert and --key" ;;
	*) die "--tls is acme, internal or files" ;;
	esac

	for f in "$PEER" "$PEER_KEY" "$REPLICA" "$KEY_ID" "$SECRET"; do
		[ -z "$f" ] || [ -f "$f" ] || die "no such file: $f"
	done
	[ -z "$KEY_ID$SECRET" ] || { [ -n "$KEY_ID" ] && [ -n "$SECRET" ]; } || die "--replica-key-id and --replica-secret go together"
	if [ -n "$PEER_KEY" ]; then
		[ $STANDBY = 1 ] || die "--peer-master-key is for --standby"
		[ "$(wc -c <"$PEER_KEY")" -eq 32 ] || die "a master key is 32 bytes"
	fi
	if [ $STANDBY = 1 ]; then
		[ -n "$PEER" ] || [ -e /etc/warden-hub/peer.json ] || die "--standby needs --peer"
		[ -n "$PEER_KEY" ] || [ -e /etc/warden-hub/peer-master-key ] || die "--standby needs --peer-master-key"
		[ -n "$REPLICA" ] || grep -qs '^WARDEN_REPLICA_CONFIG=' /etc/warden-hub/hub.env || die "--standby needs --replica-config"
	fi
	if [ -n "$REPLICA" ]; then
		[ -x /usr/bin/litestream ] || die "install Litestream 0.5 first: /usr/bin/litestream is missing"
		case $(/usr/bin/litestream version 2>/dev/null </dev/null) in
		0.5.* | v0.5.*) ;;
		*) die "Litestream 0.5.x is required" ;;
		esac
	fi

	if ! command -v openssl >/dev/null || ! command -v curl >/dev/null || ! command -v ss >/dev/null; then
		apt_get update
		apt_get install ca-certificates curl openssl iproute2
	fi
	trap 'rm -rf /var/lib/warden-hub-install' EXIT
	verify
	users
	install_caddy

	for p in warden-hub warden-signer; do
		install -m 0755 "$WORK/$p-linux-$ARCH" "/usr/local/bin/$p.new"
		mv -f "/usr/local/bin/$p.new" "/usr/local/bin/$p"
	done
	install -m 0644 $WORK/warden-hub.service $WORK/warden-signer.service $WORK/litestream.service /etc/systemd/system/

	install -d -o root -g warden -m 0750 /etc/warden-hub
	install -d -o root -g root -m 0700 /etc/warden-signer
	install -d -o warden -g warden -m 0700 /var/lib/warden-hub
	install -d -o warden-signer -g warden-sock -m 0700 /var/lib/warden-signer
	master_key /etc/warden-hub/master-key
	master_key /etc/warden-signer/master-key
	printf 'WARDEN_RP_ID=%s\nWARDEN_ORIGIN=https://%s\n' "$RP_ID" "$DOMAIN" >/etc/warden-signer/signer.env
	if [ ! -e /etc/warden-hub/hub.env ]; then
		cat >/etc/warden-hub/hub.env <<ENV
WARDEN_PUBLIC_URL=https://$DOMAIN
WARDEN_RP_ID=$RP_ID
WARDEN_HTTP_LISTEN=127.0.0.1:8480
WARDEN_AGENT_LISTEN=:8443
WARDEN_ENROLL_LISTEN=:8444
WARDEN_STATE_DIR=/var/lib/warden-hub
WARDEN_SIGNER_SOCKET=/run/warden-signer/signer.sock
WARDEN_ROLE=primary
WARDEN_ADMIN_CIDRS=$ADMIN_CIDRS
ENV
		chmod 0640 /etc/warden-hub/hub.env
		chgrp warden /etc/warden-hub/hub.env
	fi
	# Caddy is in front of the UI, at exactly this address; without it every
	# browser would share one. Agents connect to the hub directly.
	set_env WARDEN_TRUSTED_PROXY 127.0.0.1
	set_env WARDEN_AGENTS_BEHIND_PROXY false
	[ -e /etc/warden-hub/litestream.yml ] || install -o root -g warden -m 0640 $WORK/litestream.yml /etc/warden-hub/litestream.yml

	pair_and_replicate
	publish
	caddyfile
	systemctl daemon-reload

	code=
	if [ ! -e /var/lib/warden-signer/.initialized ]; then
		# Run as the signer, with the key as a credential, like the service. The
		# setup code comes back on this terminal and reaches no log.
		code=$(systemd-run --quiet --pipe --wait --collect -p User=warden-signer -p Group=warden-sock \
			-p LoadCredential=master-key:/etc/warden-signer/master-key \
			-p StateDirectory=warden-signer -p StateDirectoryMode=0700 -p UMask=0077 \
			/usr/local/bin/warden-signer init) || die "warden-signer init failed (keys that already exist are never replaced)"
		: >/var/lib/warden-signer/.initialized
	fi

	systemctl enable --quiet warden-signer warden-hub caddy
	systemctl restart warden-signer
	n=0
	while [ ! -S /run/warden-signer/signer.sock ]; do
		n=$((n + 1))
		[ $n -lt 30 ] || die "warden-signer does not start; see journalctl -u warden-signer"
		sleep 1
	done
	# init creates the hub's identity and writes peer.json for the other hub.
	systemctl stop warden-hub
	systemd-run --quiet --pipe --wait --collect -p User=warden -p Group=warden -p SupplementaryGroups=warden-sock \
		-p LoadCredential=master-key:/etc/warden-hub/master-key -p StateDirectory=warden-hub -p StateDirectoryMode=0700 \
		-p UMask=0077 /usr/local/bin/warden-hub init -config /etc/warden-hub/hub.env || die "warden-hub init failed"
	systemctl restart warden-hub
	systemctl reload-or-restart caddy
	role=$(sed -n 's/^WARDEN_ROLE=//p' /etc/warden-hub/hub.env)
	if [ "$role" = standby ]; then
		# A standby only reads the replica.
		systemctl disable --now --quiet litestream 2>/dev/null || true
	elif [ -e /etc/warden-hub/litestream.env ] && grep -q '^WARDEN_REPLICA_CONFIG=' /etc/warden-hub/hub.env; then
		systemctl enable --quiet litestream
		systemctl restart litestream
	fi
	say "hub installed as $role: https://$DOMAIN"
	say "for the other hub: copy /var/lib/warden-hub/peer.json to it (--peer)"
	say "open ports 443, 8443 and 8444 (and 80 for public certificates)"
	say "copy the two master keys somewhere offline: /etc/warden-hub/master-key /etc/warden-signer/master-key"
	[ -z "$code" ] || printf '%s\n' "$code"
}

main "$@"
exit 0
}
