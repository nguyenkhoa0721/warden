#!/bin/sh
# Runs as root inside the test machine: the real CrowdSec package from its
# official repository, installed by install-agent.sh and used by the real agent.
# It downloads that repository's key and package and the hub items, nothing
# else, and never registers with CrowdSec's central API.
#   test/lab/install/run.sh MACHINE crowdsec
build=$1
dir=$(dirname "$0")
set -- lib "$build"
. "$dir/inside.sh"

real_shims() {
	shims
	sed -i 's|^https://packagecloud.io/crowdsec/crowdsec/gpgkey) .*|https://packagecloud.io/crowdsec/crowdsec/gpgkey) exec /usr/bin/curl "$@" ;;|' $T/shims/curl
	cat >$T/shims/apt-get <<'SHIM'
#!/bin/sh
case "$* " in
# Only CrowdSec's index is refreshed.
*" update ") exec /usr/bin/apt-get -q -o Dir::Etc::sourcelist=sources.list.d/warden-crowdsec.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 update ;;
*" install crowdsec "* | *" purge crowdsec ") exec /usr/bin/apt-get "$@" ;;
*) echo "test: refusing apt-get $*" >&2; exit 1 ;;
esac
SHIM
}

agent_install() { # log
	fingerprint=$(cat /var/lib/warden-hub/ca.fingerprint)
	PATH=$T/shims:$PATH sh -c 'curl -fsSL https://localhost/install.sh | sh -s -- --no-crowdsec-sharing --token "$1" --ca-fingerprint "$2"' \
		sh "$TOKEN" "$fingerprint" >"$1" 2>&1
}
uninstall() { PATH=$T/shims:$PATH /usr/local/sbin/warden-uninstall "$@"; }
port_of() { sed -n 's/^WARDEN_CROWDSEC_URL=http:\/\/127\.0\.0\.1://p' /etc/warden/agent.env; }
not_registered() { [ ! -s /etc/crowdsec/online_api_credentials.yaml ]; }
loopback_only() { ! ss -H -ltn "sport = :$(port_of)" | awk '{print $4}' | grep -qv '^127\.'; }
lapi_works() {
	wait_for 30 /usr/bin/curl -fsS -o /dev/null -H "X-Api-Key: $(cat /etc/warden/crowdsec-bouncer.key)" "http://127.0.0.1:$(port_of)/v1/decisions/stream?startup=true"
}
collections() {
	for c in sshd traefik appsec-virtual-patching appsec-generic-rules; do
		cscli collections list -o raw | grep -q "^crowdsecurity/$c,enabled" || return 1
	done
}

install_and_check() { # label, expected port
	new_token
	agent_install $T/cs-install.log
	rc=$?
	grep -E 'warden:|rror' $T/cs-install.log | sed 's/^/    /'
	check "$1: install" test $rc = 0
	check "$1: CrowdSec on port $2" test "$(port_of)" = "$2"
	check "$1: Local API on loopback only" loopback_only
	check "$1: bouncer key works" lapi_works
	check "$1: collections" collections
	check "$1: not registered with the central API" not_registered
	check "$1: CrowdSec active" active crowdsec
	check "$1: agent active" active warden-agent
	check "$1: CrowdSec configuration valid" crowdsec -c /etc/crowdsec/config.yaml -t
	key=$(sha256sum /etc/warden/crowdsec-bouncer.key)
	pid=$(main_pid)
	cpid=$(systemctl show -p MainPID --value crowdsec)
	agent_install $T/cs-again.log
	check "$1: second run" test $? = 0
	check "$1: second run keeps the port" test "$(port_of)" = "$2"
	check "$1: second run keeps the bouncer key" test "$(sha256sum /etc/warden/crowdsec-bouncer.key)" = "$key"
	check "$1: second run keeps the agent" test "$(main_pid)" = "$pid"
	echo "    CrowdSec restarted by the second run: $([ "$(systemctl show -p MainPID --value crowdsec)" = "$cpid" ] && echo no || echo yes)"
}

[ "${LIB:-0}" != 1 ] || return 0 2>/dev/null

mkdir -p $T /usr/local/lib/warden-test
enforce_sandbox
# What an earlier run left behind: its log, and rsyslog stopped.
rm -f /var/log/crowdsec.log
[ ! -e $T/auth.log.saved ] || mv $T/auth.log.saved /var/log/auth.log
systemctl start syslog.socket rsyslog
# No signal can leave even if something registers.
grep -q 'api.crowdsec.net' /etc/hosts || echo '127.0.0.1 api.crowdsec.net # warden-test' >>/etc/hosts
echo 'crowdsec crowdsec/capi boolean false' | debconf-set-selections
real_shims
if command -v cscli >/dev/null; then
	[ ! -x /usr/local/sbin/warden-uninstall ] || uninstall >/dev/null 2>&1
	PATH=$T/shims:$PATH apt-get -y purge crowdsec >/dev/null 2>&1
fi
clean
install -m 755 "$build/stub" /usr/local/lib/warden-test/stub
fake_caddy
mkdir -p /run/sshd
check "install-hub" env PATH=$T/shims:"$PATH" sh "$build/release/install-hub.sh" --release-dir "$build/release" --domain localhost --tls internal
wait_for 20 test -s /var/lib/stub-caddy/root.crt
install -m 644 /var/lib/stub-caddy/root.crt /usr/local/share/ca-certificates/warden-test.crt
update-ca-certificates >/dev/null 2>&1

echo "--- port 8080 busy"
systemd-run --quiet --unit=wt-8080 nc -lk 127.0.0.1 8080
install_and_check busy 8180
check "uninstall keeps CrowdSec" uninstall
check "CrowdSec still running" active crowdsec
check "bouncer removed" sh -c '! cscli bouncers list -o raw | grep -q warden-agent'
new_token
agent_install $T/cs-reuse.log
check "reinstall over a kept CrowdSec" test $? = 0
check "reinstall: bouncer key works" lapi_works
check "uninstall --remove-crowdsec" uninstall --remove-crowdsec
check "CrowdSec logs removed" absent /var/log/crowdsec.log
check "package purged" sh -c '! dpkg -s crowdsec'
check "nothing left in /etc/crowdsec" absent /etc/crowdsec
systemctl stop wt-8080

# As on Debian 12: no rsyslog, so sshd is only in the journal.
echo "--- port 8080 free, no rsyslog"
systemctl stop syslog.socket rsyslog
[ ! -e /var/log/auth.log ] || mv /var/log/auth.log $T/auth.log.saved
install_and_check free 8080
check "no rsyslog: sshd read from the journal" grep -rq '_SYSTEMD_UNIT=ssh.service' /etc/crowdsec/acquis.d
. "$dir/crowdsec-bans.sh"
if [ -x "$build/appsec.test" ]; then
	echo "--- AppSec under the shipped unit"
	check "AppSec: off, log, rejected, block, off" sh "$dir/crowdsec-appsec.sh" "$build"
	sed -n 's/^ *lab_linux_test.go:[0-9]*: /    /p; /memory peak/p' $T/check.log
fi
. "$dir/crowdsec-load.sh"
check "the Local API accepts the agent's user agent" sh -c '! grep -q "bad user agent .warden-agent" /var/log/crowdsec.log'
[ ! -e $T/auth.log.saved ] || mv $T/auth.log.saved /var/log/auth.log
systemctl start syslog.socket rsyslog
echo "crowdsec: $failures failure(s)"
[ $failures = 0 ]
