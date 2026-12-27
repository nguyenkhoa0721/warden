#!/bin/sh
# Installs the Warden agent on a Linux with systemd, x86-64 or ARM64. Asks
# nothing and can be run again.
#
#   curl -fsSL https://hub/install.sh | sudo sh -s -- --token T --ca-fingerprint F
#
# Options: --hub URL, --enroll-addr HOST:PORT, --release-url URL,
# --token-file FILE, --allow-downgrade, --no-crowdsec-sharing.
#
# CrowdSec, as packaged, registers with its central service: the server then
# sends the addresses it caught attacking and gets the community blocklist back.
# --no-crowdsec-sharing turns that off; it takes effect only when this script is
# the one that installs CrowdSec.
#
# The token: with the command above it is in the argument list of sudo until the
# script ends, and sudo writes it to the authentication log. This script drops
# it from its own argument list as soon as the release is verified, hands it to
# the agent on standard input and never prints it. It works once and for 15
# minutes, and enrollment, which spends it, is the first thing done.
#
# Everything is inside one brace group: a truncated download runs nothing.
{
set -eu

HUB_URL="@HUB_URL@"
RELEASE_PUBKEY="@RELEASE_PUBKEY_BASE64@"
WORK=/var/lib/warden-install
ETC=/etc/warden
FRAGMENT=/etc/ssh/sshd_config.d/60-warden.conf
BOUNCER_KEY=/etc/warden/crowdsec-bouncer.key

say() { printf 'warden: %s\n' "$*"; }
warn() { printf 'warden: WARNING: %s\n' "$*" >&2; }
die() { printf 'warden: ERROR: %s\n' "$*" >&2; exit 1; }

apt_get() {
	DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confold -q -y "$@" </dev/null
}

fetch() { # url destination
	curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --max-time 600 --max-filesize 209715200 -o "$2" "$1" </dev/null ||
		die "cannot download $1"
}

check_system() {
	[ "$(id -u)" = 0 ] || die "run as root (use sudo)"
	[ "$(uname -s)" = Linux ] || die "this is not Linux"
	case $(uname -m) in
	x86_64) ARCH=amd64 ;;
	aarch64 | arm64) ARCH=arm64 ;;
	*) die "unsupported processor: $(uname -m)" ;;
	esac
	[ -d /run/systemd/system ] || die "systemd is required"
	PKG=none
	for p in apt-get dnf yum zypper pacman; do
		if command -v $p >/dev/null; then
			PKG=$p
			break
		fi
	done
}

have_tools() {
	for c in curl openssl nft ss flock; do
		command -v $c >/dev/null || return 1
	done
}

install_tools() {
	case $PKG in
	apt-get)
		apt_get update
		apt_get install ca-certificates curl openssl nftables iproute2
		;;
	dnf | yum)
		$PKG -q -y install ca-certificates openssl nftables iproute util-linux </dev/null
		# Minimal systems have curl-minimal, which conflicts with curl.
		command -v curl >/dev/null || $PKG -q -y install curl </dev/null
		;;
	zypper) zypper -q -n install ca-certificates curl openssl nftables iproute2 util-linux </dev/null ;;
	pacman) pacman -S --needed --noconfirm ca-certificates curl openssl nftables iproute2 util-linux </dev/null ;;
	esac
	have_tools || die "curl, openssl, nft, ss and flock are needed; install them and run this again"
}

# ssh_unit prints the running OpenSSH service: ssh on Debian, sshd elsewhere.
ssh_unit() {
	for u in ssh sshd; do
		if systemctl is-active --quiet $u.service; then
			echo $u
			return 0
		fi
	done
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

# download fetches one file named by the verified manifest and checks its hash.
download() { # name
	want=$(awk -v f="$1" 'NF == 2 && $2 == f { print $1 }' "$WORK/MANIFEST")
	[ -n "$want" ] || die "the release has no file $1"
	fetch "$RELEASE_URL/$1" "$WORK/$1"
	got=$(sha256sum "$WORK/$1" | cut -d' ' -f1)
	[ "$got" = "$want" ] || die "$1 does not match the signed manifest"
}

fetch_release() {
	# An older one cannot check this signature, which would look like a forgery.
	case $(openssl version) in
	"OpenSSL "[3-9]*) ;;
	*) die "OpenSSL 3 or newer is required, this system has $(openssl version)" ;;
	esac
	fetch "$RELEASE_URL/MANIFEST" "$WORK/MANIFEST"
	fetch "$RELEASE_URL/MANIFEST.sig" "$WORK/MANIFEST.sig"
	printf -- '-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n' "$RELEASE_PUBKEY" >"$WORK/release.pub"
	openssl pkeyutl -verify -pubin -inkey "$WORK/release.pub" -rawin \
		-in "$WORK/MANIFEST" -sigfile "$WORK/MANIFEST.sig" >/dev/null 2>&1 </dev/null ||
		die "the release signature is wrong: nothing was installed"
	[ "$(head -n 1 "$WORK/MANIFEST")" = "warden-release v1" ] || die "unknown release format"
	VERSION=$(sed -n '2s/^version \([0-9A-Za-z.+~-]*\)$/\1/p' "$WORK/MANIFEST")
	[ -n "$VERSION" ] || die "the release has no version"
	have=$(highest_version "$(cat $ETC/version 2>/dev/null)" /usr/local/bin/warden-agent)
	if [ -n "$have" ] && [ "$ALLOW_DOWNGRADE" = 0 ]; then
		newest=$(printf '%s\n%s\n' "$have" "$VERSION" | sort -V | tail -n 1)
		[ "$newest" = "$VERSION" ] || die "version $VERSION is older than the installed $have (--allow-downgrade overrides)"
	fi
	for f in "warden-agent-linux-$ARCH" "warden-fw-linux-$ARCH" warden-agent.service \
		warden-agent-safe.service warden-fw-boot.service install-agent.sh uninstall-agent.sh; do
		download "$f"
	done
}

# put installs a file atomically and notes whether anything changed.
put() { # source destination mode
	if [ -f "$2" ] && cmp -s "$1" "$2"; then
		return 0
	fi
	install -o root -g root -m "$3" "$1" "$2.new"
	mv -f "$2.new" "$2"
	CHANGED=1
}

install_files() {
	CHANGED=0
	install -d -o root -g root -m 0755 $ETC
	install -d -o root -g root -m 0700 /var/lib/warden
	put "$WORK/warden-fw-linux-$ARCH" /usr/local/bin/warden-fw 0755
	put "$WORK/warden-agent-linux-$ARCH" /usr/local/bin/warden-agent 0755
	for u in warden-agent.service warden-agent-safe.service warden-fw-boot.service; do
		put "$WORK/$u" "/etc/systemd/system/$u" 0644
	done
	put "$WORK/uninstall-agent.sh" /usr/local/sbin/warden-uninstall 0755
	# The agent verifies its own updates with this key.
	printf -- '-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n' "$RELEASE_PUBKEY" >"$WORK/installed.pub"
	put "$WORK/installed.pub" $ETC/release.pub 0644
	printf '%s\n' "$VERSION" >$ETC/version
	systemctl daemon-reload
}

enroll() {
	if [ -e $ETC/enrolled ]; then
		say "already enrolled; the token is not used"
		rm -f /var/lib/warden-install/token
		return 0
	fi
	[ -s "$WORK/token" ] || die "--token is required to enroll"
	[ -n "$FINGERPRINT" ] || die "--ca-fingerprint is required to enroll"
	/usr/local/bin/warden-agent enroll --hub "$ENROLL_ADDR" --ca-fingerprint "$FINGERPRINT" \
		--token-stdin <"$WORK/token" || die "enrollment failed; get a new command from the hub and run it again"
	rm -f /var/lib/warden-install/token
	: >$ETC/enrolled
	say "enrolled with $ENROLL_ADDR"
}

skip_terminal() {
	warn "the web terminal is NOT set up on this server: $*"
	warn "everything else works; sshd was left as it was"
}

sshd_effective() { # keyword
	/usr/sbin/sshd -T 2>/dev/null </dev/null | awk -v k="$1" '$1 == k { sub(/^[^ ]+ /, ""); print; exit }'
}

# The agent writes CA and principals files only where these directories exist,
# so they exist only when the terminal is set up.
remove_ssh_dirs() {
	rm -rf /etc/ssh/warden
}

# The fragment only adds certificate login. authorized_keys is never touched.
setup_ssh() {
	[ -x /usr/sbin/sshd ] || { skip_terminal "no OpenSSH server"; return 0; }
	# Socket-activated sshd has no /run/sshd until the first connection.
	[ -d /run/sshd ] || install -d -m 0755 /run/sshd
	/usr/sbin/sshd -t >/dev/null 2>&1 </dev/null || { skip_terminal "the sshd configuration already fails 'sshd -t'"; return 0; }

	cat >"$WORK/60-warden.conf" <<'FRAGMENT'
# Managed by Warden.
TrustedUserCAKeys /etc/ssh/warden/ca.pub
AuthorizedPrincipalsFile /etc/ssh/warden/principals/%u
LogLevel VERBOSE
FRAGMENT
	if [ -e $FRAGMENT ]; then
		if cmp -s "$WORK/60-warden.conf" $FRAGMENT; then
			say "sshd fragment already in place"
			return 0
		fi
		skip_terminal "$FRAGMENT exists and is not Warden's"
		return 0
	fi
	for k in trustedusercakeys authorizedprincipalsfile; do
		v=$(sshd_effective $k)
		case $v in
		"" | none) ;;
		*) skip_terminal "sshd already sets $k to $v"; return 0 ;;
		esac
	done
	# sshd -T does not show what Match blocks set.
	if grep -rqsiE '^[[:space:]]*(TrustedUserCAKeys|AuthorizedPrincipalsFile)([[:space:]=]|$)' /etc/ssh/sshd_config /etc/ssh/sshd_config.d; then
		skip_terminal "the sshd configuration already mentions TrustedUserCAKeys or AuthorizedPrincipalsFile"
		return 0
	fi

	install -d -o root -g root -m 0755 /etc/ssh/warden /etc/ssh/warden/principals /etc/ssh/sshd_config.d
	[ -e /etc/ssh/warden/ca.pub ] || install -o root -g root -m 0644 /dev/null /etc/ssh/warden/ca.pub
	install -o root -g root -m 0644 "$WORK/60-warden.conf" $FRAGMENT
	if ! /usr/sbin/sshd -t </dev/null ||
		[ "$(sshd_effective trustedusercakeys)" != /etc/ssh/warden/ca.pub ] ||
		[ "$(sshd_effective authorizedprincipalsfile)" != "/etc/ssh/warden/principals/%u" ]; then
		rm -f /etc/ssh/sshd_config.d/60-warden.conf
		remove_ssh_dirs
		skip_terminal "sshd did not accept the fragment, or does not include sshd_config.d; it was removed"
		return 0
	fi
	# Reload, never restart. An inactive service reads the file when it starts.
	unit=$(ssh_unit)
	if [ -n "$unit" ]; then
		if ! systemctl reload "$unit" </dev/null; then
			rm -f /etc/ssh/sshd_config.d/60-warden.conf
			remove_ssh_dirs
			systemctl reload "$unit" </dev/null || true
			skip_terminal "sshd could not reload; the fragment was removed"
			return 0
		fi
	fi
	# The agent writes the CA file when it starts.
	CHANGED=1
	say "sshd accepts Warden certificates"
}

port_busy() { [ -n "$(ss -H -ltn "sport = :$1" </dev/null)" ]; }

crowdsec_port() {
	sed -n 's/^url:[[:space:]]*http:\/\/127\.0\.0\.1:\([0-9][0-9]*\).*/\1/p' /etc/crowdsec/local_api_credentials.yaml 2>/dev/null | head -n 1
}

install_crowdsec_apt() {
	install -d -m 0755 /etc/apt/keyrings
	fetch https://packagecloud.io/crowdsec/crowdsec/gpgkey "$WORK/crowdsec.asc"
	install -m 0644 "$WORK/crowdsec.asc" /etc/apt/keyrings/warden-crowdsec.asc
	echo 'deb [signed-by=/etc/apt/keyrings/warden-crowdsec.asc] https://packagecloud.io/crowdsec/crowdsec/any any main' >/etc/apt/sources.list.d/warden-crowdsec.list
	# The distribution ships a much older CrowdSec under the same name.
	printf 'Package: crowdsec\nPin: release o=packagecloud.io/crowdsec/crowdsec\nPin-Priority: 1001\n' >/etc/apt/preferences.d/warden-crowdsec
	if [ "$SHARING" = 0 ]; then
		# The answer the package would otherwise take as yes.
		echo 'crowdsec crowdsec/capi boolean false' | debconf-set-selections
	fi
	apt_get update
	apt_get install crowdsec
}

install_crowdsec_rpm() {
	repo=/etc/yum.repos.d/warden-crowdsec.repo
	[ "$PKG" != zypper ] || repo=/etc/zypp/repos.d/warden-crowdsec.repo
	cat >$repo <<'REPO'
[warden-crowdsec]
name=CrowdSec
baseurl=https://packagecloud.io/crowdsec/crowdsec/rpm_any/rpm_any/$basearch
enabled=1
repo_gpgcheck=1
gpgcheck=1
gpgkey=https://packagecloud.io/crowdsec/crowdsec/gpgkey
 https://packagecloud.io/crowdsec/crowdsec/gpgkey/crowdsec-crowdsec-C822EDD6B39954A1.pub.gpg
 https://packagecloud.io/crowdsec/crowdsec/gpgkey/crowdsec-crowdsec-FED78314A2468CCF.pub.gpg
REPO
	if [ "$PKG" = zypper ]; then
		zypper -q -n --gpg-auto-import-keys refresh warden-crowdsec </dev/null
		zypper -q -n install crowdsec </dev/null
	else
		$PKG -q -y install crowdsec </dev/null
	fi
}

setup_crowdsec() {
	if command -v cscli >/dev/null; then
		say "CrowdSec is already installed; its settings are kept"
	else
		case $PKG in
		apt-get) ;;
		dnf | yum | zypper)
			# Only the Debian package can be told beforehand not to register.
			[ "$SHARING" = 1 ] || { warn "CrowdSec was NOT installed: its package for this system cannot be kept from sharing. Install it yourself and run this again."; return 0; }
			;;
		*)
			warn "CrowdSec was NOT installed: it has no package for this system. The firewall and the watching work; attacks are not blocked by themselves. Install CrowdSec yourself and run this again."
			return 0
			;;
		esac
		install -d -m 0755 /etc/crowdsec
		port=8080
		if port_busy 8080; then
			port=8180
			while port_busy $port; do port=$((port + 1)); [ $port -lt 8280 ] || die "no free port for CrowdSec"; done
			say "port 8080 is in use; CrowdSec will use 127.0.0.1:$port"
		fi
		if [ ! -e /etc/crowdsec/config.yaml.local ]; then
			printf 'api:\n  server:\n    listen_uri: 127.0.0.1:%s\n' "$port" >/etc/crowdsec/config.yaml.local
		fi
		case $PKG in
		apt-get) install_crowdsec_apt ;;
		*) install_crowdsec_rpm ;;
		esac
		if [ "$port" != 8080 ]; then
			sed -i "s|^url:.*|url: http://127.0.0.1:$port|" /etc/crowdsec/local_api_credentials.yaml
		fi
	fi
	command -v cscli >/dev/null || die "CrowdSec has no cscli"
	if [ -s /etc/crowdsec/online_api_credentials.yaml ]; then
		say "CrowdSec shares the attacks it sees with its central service and gets its blocklist"
		[ "$SHARING" = 1 ] || warn "CrowdSec was already registered; see docs/operations.md to stop sharing"
	else
		say "CrowdSec shares nothing and gets no community blocklist"
	fi
	port=$(crowdsec_port)
	[ -n "$port" ] || die "CrowdSec's Local API is not on 127.0.0.1; see /etc/crowdsec"

	cscli collections install crowdsecurity/sshd crowdsecurity/traefik </dev/null || die "cannot install the CrowdSec collections"
	# Rules only. AppSec stays off until an appsec acquisition is added, which
	# the agent does when someone turns it on.
	cscli collections install crowdsecurity/appsec-virtual-patching crowdsecurity/appsec-generic-rules </dev/null ||
		warn "cannot install the AppSec rules; AppSec cannot be turned on until they are"
	# Where the agent writes when AppSec is turned on.
	install -d -m 0755 /etc/crowdsec/acquis.d /etc/crowdsec/appsec-configs
	# Without a log file (no rsyslog) sshd is only in the journal. The package's
	# own setup covers that; this is for a CrowdSec that was configured before.
	if ! grep -rqsE 'auth\.log|log/secure|ssh(d)?\.service' /etc/crowdsec/acquis.yaml /etc/crowdsec/acquis.d; then
		install -d /etc/crowdsec/acquis.d
		unit=$(ssh_unit)
		unit=${unit:-sshd}
		printf 'source: journalctl\njournalctl_filter:\n  - "_SYSTEMD_UNIT=%s.service"\nlabels:\n  type: syslog\n' "$unit" >/etc/crowdsec/acquis.d/warden-sshd.yaml
	fi
	# Coolify's proxy, once its access log is switched on as the UI explains.
	if [ -d /data/coolify/proxy ] && ! grep -rqs traefik /etc/crowdsec/acquis.yaml /etc/crowdsec/acquis.d; then
		install -d /etc/crowdsec/acquis.d
		printf 'filenames:\n  - /data/coolify/proxy/access.log\nlabels:\n  type: traefik\n' >/etc/crowdsec/acquis.d/warden-traefik.yaml
	fi
	systemctl enable crowdsec </dev/null >/dev/null 2>&1 || true
	systemctl restart crowdsec </dev/null || die "CrowdSec does not start; see journalctl -u crowdsec"
	if ss -H -ltn "sport = :$port" </dev/null | awk '{print $4}' | grep -qvE '^(127\.|\[::1\])'; then
		warn "port $port also listens beyond loopback; check CrowdSec's listen_uri"
	fi

	if [ ! -s $BOUNCER_KEY ]; then
		cscli bouncers delete warden-agent </dev/null >/dev/null 2>&1 || true
		(umask 077 && cscli bouncers add warden-agent -o raw </dev/null >$BOUNCER_KEY.new) || die "cannot register with CrowdSec"
		mv -f $BOUNCER_KEY.new $BOUNCER_KEY
		CHANGED=1
	fi
	chmod 0600 $BOUNCER_KEY
	printf 'WARDEN_CROWDSEC_URL=http://127.0.0.1:%s\nWARDEN_CROWDSEC_KEY_FILE=%s\n' "$port" "$BOUNCER_KEY" >"$WORK/agent.env"
	put "$WORK/agent.env" $ETC/agent.env 0644
}

start_services() {
	systemctl enable --quiet warden-fw-boot.service warden-agent.service </dev/null
	systemctl restart warden-fw-boot.service </dev/null || die "warden-fw boot failed; see journalctl -u warden-fw-boot"
	systemctl stop warden-agent-safe.service </dev/null 2>/dev/null || true
	systemctl reset-failed warden-agent.service </dev/null 2>/dev/null || true
	if [ "$CHANGED" = 1 ] || ! systemctl is-active --quiet warden-agent; then
		systemctl restart warden-agent.service </dev/null || die "the agent does not start; see journalctl -u warden-agent"
	fi
}

warn_other_firewalls() {
	if command -v ufw >/dev/null && ufw status 2>/dev/null </dev/null | grep -q '^Status: active'; then
		warn "ufw is active. Warden leaves it on; a port must be allowed by both."
	fi
	if systemctl is-active --quiet firewalld; then
		warn "firewalld is active. Warden leaves it on; a port must be allowed by both."
	fi
}

main() {
	umask 022
	TOKEN=
	TOKEN_FILE=
	FINGERPRINT=
	ENROLL_ADDR=
	RELEASE_URL=
	ALLOW_DOWNGRADE=0
	SHARING=1
	STAGE=1
	while [ $# -gt 0 ]; do
		case $1 in
		--token) [ $# -ge 2 ] || die "--token needs a value"; TOKEN=$2; shift 2 ;;
		--token-file) [ $# -ge 2 ] || die "--token-file needs a value"; TOKEN_FILE=$2; shift 2 ;;
		--ca-fingerprint) [ $# -ge 2 ] || die "--ca-fingerprint needs a value"; FINGERPRINT=$2; shift 2 ;;
		--hub) [ $# -ge 2 ] || die "--hub needs a value"; HUB_URL=$2; shift 2 ;;
		--enroll-addr) [ $# -ge 2 ] || die "--enroll-addr needs a value"; ENROLL_ADDR=$2; shift 2 ;;
		--release-url) [ $# -ge 2 ] || die "--release-url needs a value"; RELEASE_URL=$2; shift 2 ;;
		--allow-downgrade) ALLOW_DOWNGRADE=1; shift ;;
		--no-crowdsec-sharing) SHARING=0; shift ;;
		--verified) STAGE=2; shift ;;
		*) die "unknown argument (see the head of the script)" ;;
		esac
	done
	check_system
	# The unsubstituted placeholders start with @.
	case $RELEASE_PUBKEY in "" | @*) die "this script has no release key: use the one from a signed release" ;; esac
	case $HUB_URL in
	https://*) ;;
	*) die "--hub https://... is required" ;;
	esac
	HUB_URL=${HUB_URL%/}
	case ${HUB_URL#https://} in "" | *[!A-Za-z0-9.:\[\]-]*) die "the hub address is not valid" ;; esac
	[ -n "$RELEASE_URL" ] || RELEASE_URL=$HUB_URL/release
	if [ -z "$ENROLL_ADDR" ]; then
		host=${HUB_URL#https://}
		case $host in
		\[*) host=${host%%]*}] ;;
		*) host=${host%%:*} ;;
		esac
		ENROLL_ADDR=$host:8444
	fi
	case $ENROLL_ADDR in *[!A-Za-z0-9.:\[\]-]*) die "--enroll-addr is not valid" ;; esac
	FINGERPRINT=$(printf '%s' "$FINGERPRINT" | tr -d ':' | tr 'A-F' 'a-f')
	case $FINGERPRINT in *[!0-9a-f]*) die "--ca-fingerprint is not hexadecimal" ;; esac
	[ -z "$FINGERPRINT" ] || [ ${#FINGERPRINT} = 64 ] || die "--ca-fingerprint must be 64 hexadecimal digits"

	if [ $STAGE = 1 ]; then
		command -v flock >/dev/null || install_tools
		exec 9>/run/warden-install.lock
		flock -n 9 || die "another installation is running"
		rm -rf /var/lib/warden-install
		install -d -o root -g root -m 0700 $WORK
		trap 'rm -rf /var/lib/warden-install' EXIT
		trap 'exit 1' INT TERM HUP
		if [ -n "$TOKEN_FILE" ]; then
			TOKEN=$(head -c 512 "$TOKEN_FILE")
		fi
		case $TOKEN in *[!A-Za-z0-9._~=-]*) die "the token has characters no token has" ;; esac
		# printf is built into the shell: the token is in no new argument list.
		(umask 077 && printf '%s' "$TOKEN" >$WORK/token)
		TOKEN=
		[ -s $WORK/token ] || [ -e $ETC/enrolled ] || die "--token is required"
		have_tools || install_tools
		fetch_release
		say "release $VERSION verified"
		# Continue in the verified copy, without the token in the arguments.
		set -- --verified --hub "$HUB_URL" --release-url "$RELEASE_URL" --enroll-addr "$ENROLL_ADDR" --ca-fingerprint "$FINGERPRINT"
		[ $ALLOW_DOWNGRADE = 0 ] || set -- "$@" --allow-downgrade
		[ $SHARING = 1 ] || set -- "$@" --no-crowdsec-sharing
		exec sh $WORK/install-agent.sh "$@" </dev/null
	fi

	[ -s $WORK/MANIFEST ] || die "--verified is used by the script itself only"
	trap 'rm -rf /var/lib/warden-install' EXIT
	trap 'exit 1' INT TERM HUP
	VERSION=$(sed -n '2s/^version //p' $WORK/MANIFEST)
	install_files
	enroll
	setup_ssh
	# The agent first: if CrowdSec fails, the server is still watched and a
	# second run finishes the job. Then once more if CrowdSec changed things.
	start_services
	CHANGED=0
	setup_crowdsec
	start_services
	warn_other_firewalls
	say "installed $VERSION. The server is in observe mode: nothing is blocked until you turn it on in the UI."
}

main "$@"
exit 0
}
