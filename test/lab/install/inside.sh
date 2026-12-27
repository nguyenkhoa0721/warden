#!/bin/sh
# Runs as root inside the test machine; see run.sh.
set -u
phase=$1
build=$2
T=/root/warden-test
TOKEN=installtesttoken0123456789
failures=0

check() { # description, command...
	what=$1
	shift
	if "$@" >/root/warden-test/check.log 2>&1; then
		echo "PASS $what"
	else
		echo "FAIL $what"
		tail -n 8 /root/warden-test/check.log | sed 's/^/    | /'
		failures=$((failures + 1))
	fi
}
absent() { [ ! -e "$1" ]; }
active() { systemctl is-active --quiet "$1"; }
wait_for() { # seconds, command...
	n=$1
	shift
	while [ "$n" -gt 0 ]; do
		"$@" >/dev/null 2>&1 && return 0
		sleep 1
		n=$((n - 1))
	done
	return 1
}
main_pid() { systemctl show -p MainPID --value warden-agent; }

# Nothing may be downloaded: curl reaches only this machine, apt-get only the
# local stand-in for CrowdSec.
shims() {
	mkdir -p $T/shims
	cat >$T/shims/curl <<'SHIM'
#!/bin/sh
out= url=
prev=
for a in "$@"; do
	[ "$prev" != -o ] || out=$a
	case $a in https://*) url=$a ;; esac
	prev=$a
done
case $url in
https://localhost/*) exec /usr/bin/curl "$@" ;;
https://packagecloud.io/crowdsec/crowdsec/gpgkey) echo stub-key >"$out" ;;
*) echo "test: refusing to download $url" >&2; exit 1 ;;
esac
SHIM
	cat >$T/shims/apt-get <<'SHIM'
#!/bin/sh
for a in "$@"; do last=$a; done
case "$* " in
*" update ") exit 0 ;;
*" install crowdsec ") exec dpkg -i /root/warden-test/crowdsec.deb ;;
*" purge crowdsec ") exec dpkg -P crowdsec ;;
*) echo "test: refusing apt-get $*" >&2; exit 1 ;;
esac
SHIM
	chmod +x $T/shims/curl $T/shims/apt-get
}

# The version is above those that libsqlite3 declares it breaks.
fake_crowdsec() {
	d=$T/deb
	rm -rf /root/warden-test/deb /root/warden-test/crowdsec.deb
	mkdir -p $d/DEBIAN $d/usr/bin $d/usr/lib/systemd/system $d/etc/crowdsec/acquis.d
	cat >$d/DEBIAN/control <<'END'
Package: crowdsec
Version: 99.0
Architecture: all
Maintainer: test
Description: stand-in for the install test
END
	cat >$d/DEBIAN/postinst <<'END'
#!/bin/sh
addr=$(sed -n 's/.*listen_uri: *//p' /etc/crowdsec/config.yaml.local 2>/dev/null)
addr=${addr:-127.0.0.1:8080}
printf 'url: http://%s\nlogin: stub\n' "$addr" >/etc/crowdsec/local_api_credentials.yaml
systemctl daemon-reload
END
	cat >$d/usr/bin/crowdsec <<'END'
#!/bin/sh
exec /usr/local/lib/warden-test/stub lapi "$(sed -n 's|^url: http://||p' /etc/crowdsec/local_api_credentials.yaml)"
END
	cat >$d/usr/bin/cscli <<'END'
#!/bin/sh
echo "$*" >>/root/warden-test/cscli.log
case "$1 $2" in "bouncers add") echo stub-bouncer-key ;; esac
END
	printf '[Service]\nExecStart=/usr/bin/crowdsec\n[Install]\nWantedBy=multi-user.target\n' >$d/usr/lib/systemd/system/crowdsec.service
	printf '#!/bin/sh\nsystemctl stop crowdsec\n' >$d/DEBIAN/prerm
	chmod 755 $d/DEBIAN/postinst $d/DEBIAN/prerm $d/usr/bin/crowdsec $d/usr/bin/cscli
	dpkg-deb --root-owner-group -b $d $T/crowdsec.deb >/dev/null
}

fake_caddy() {
	id caddy >/dev/null 2>&1 || useradd --system --user-group --no-create-home caddy
	printf '#!/bin/sh\nexec /usr/local/lib/warden-test/stub "$@"\n' >/usr/bin/caddy
	chmod 755 /usr/bin/caddy
	mkdir -p /etc/caddy
	echo '# The Caddyfile is an easy way (stub)' >/etc/caddy/Caddyfile
	cat >/etc/systemd/system/caddy.service <<'END'
[Service]
User=caddy
ExecStart=/usr/bin/caddy run --config /etc/caddy/Caddyfile
StateDirectory=stub-caddy
StateDirectoryMode=0755
AmbientCapabilities=CAP_NET_BIND_SERVICE
[Install]
WantedBy=multi-user.target
END
	systemctl daemon-reload
}

wipe_hub() {
	systemctl disable --now warden-hub warden-signer litestream >/dev/null 2>&1
	rm -rf /etc/warden-hub /etc/warden-signer /var/lib/warden-hub /var/lib/warden-signer /etc/systemd/system/warden-hub.service.d
	systemctl daemon-reload
}

install_hub() { # extra options
	env PATH=$T/shims:"$PATH" sh "$build/release/install-hub.sh" --release-dir "$build/release" --domain localhost --tls internal "$@"
}

setting() { grep -qx "$1" /etc/warden-hub/hub.env; }

hub_stays_up() {
	sleep 5
	systemctl is-active warden-hub && [ "$(systemctl show -p NRestarts --value warden-hub)" = 0 ]
}

# Without Caddy: the hub serves 443 itself, which takes a drop-in.
without_caddy() {
	systemctl stop caddy
	cp /etc/warden-hub/hub.env $T/hub.env.saved
	openssl req -x509 -newkey ed25519 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
		-keyout /etc/warden-hub/ui.key -out /etc/warden-hub/ui.crt 2>/dev/null
	chgrp warden /etc/warden-hub/ui.key /etc/warden-hub/ui.crt
	chmod 640 /etc/warden-hub/ui.key
	sed -i 's/^WARDEN_TRUSTED_PROXY=.*/WARDEN_TRUSTED_PROXY=/' /etc/warden-hub/hub.env
	sed -i 's/^WARDEN_HTTP_LISTEN=.*/WARDEN_HTTP_LISTEN=:443/' /etc/warden-hub/hub.env
	printf 'WARDEN_TLS_CERT=/etc/warden-hub/ui.crt\nWARDEN_TLS_KEY=/etc/warden-hub/ui.key\n' >>/etc/warden-hub/hub.env
	printf '[Service]\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n' \
		>/etc/systemd/system/warden-hub.service.d/60-port443.conf
	systemctl daemon-reload
	systemctl restart warden-hub
	check "without Caddy the hub serves 443 with the drop-in" wait_for 20 /usr/bin/curl -fsS --cacert /etc/warden-hub/ui.crt https://localhost/install.sh
	rm -f /etc/systemd/system/warden-hub.service.d/60-port443.conf /etc/warden-hub/ui.key /etc/warden-hub/ui.crt
	cat $T/hub.env.saved >/etc/warden-hub/hub.env
	systemctl daemon-reload
	systemctl restart warden-hub
	systemctl start caddy
}

# The real hub as primary, then as standby of what that one wrote, then as the
# primary again with the standby as its peer. The replica is a stand-in program:
# nothing is replicated, only the installer and the hub's start are checked.
pair_checks() {
	cp /var/lib/warden-hub/peer.json $T/primary-peer.json
	cp /etc/warden-hub/master-key $T/primary-master-key
	wipe_hub
	printf '#!/bin/sh\ncase $1 in version) echo v0.5.0 ;; *) echo "stand-in: no replica" >&2; exit 1 ;; esac\n' >/usr/bin/litestream
	chmod 755 /usr/bin/litestream
	printf 'test-key-id\n' >$T/s3-id
	printf 'test-s3-secret-value\n' >$T/s3-secret
	check "standby without its files is refused" sh -c '! sh '"$build"'/release/install-hub.sh --release-dir '"$build"'/release --domain localhost --tls internal --standby'
	install_hub --standby --peer $T/primary-peer.json --peer-master-key $T/primary-master-key \
		--replica-config "$build/release/litestream.yml" --replica-key-id $T/s3-id --replica-secret $T/s3-secret >$T/standby.log 2>&1
	check "install-hub --standby" test $? = 0
	check "standby settings" sh -c 'grep -qx WARDEN_ROLE=standby /etc/warden-hub/hub.env && grep -qx WARDEN_PEER_FILE=/etc/warden-hub/peer.json /etc/warden-hub/hub.env && grep -qx WARDEN_REPLICA_DB=/var/lib/warden-hub/core.db /etc/warden-hub/hub.env'
	check "secrets are not printed" sh -c '! grep -q test-s3-secret-value '"$T"'/standby.log'
	check "standby hub stays up" hub_stays_up
	check "standby has its credentials" test -s /run/credentials/warden-hub.service/peer-master-key -a -s /run/credentials/warden-hub.service/litestream-secret-access-key
	check "standby does not replicate" sh -c '! systemctl is-active litestream'
	check "standby wrote its own peer file" test -s /var/lib/warden-hub/peer.json
	cp /var/lib/warden-hub/peer.json $T/standby-peer.json
	wipe_hub
	rm -f /usr/bin/litestream
	install_hub --peer $T/standby-peer.json >$T/primary.log 2>&1
	check "primary takes the standby's peer file" test $? = 0
	check "primary with a peer stays up" hub_stays_up
}

clean() {
	[ ! -x /usr/local/sbin/warden-uninstall ] || PATH=$T/shims:$PATH /usr/local/sbin/warden-uninstall --remove-crowdsec >/dev/null 2>&1
	wipe_hub
	systemctl disable --now caddy wt-8080 crowdsec >/dev/null 2>&1
	rm -rf /var/lib/stub-caddy /usr/local/share/warden /etc/ssh/sshd_config.d/10-warden-test.conf /root/warden-test/cscli.log
	dpkg -s crowdsec >/dev/null 2>&1 && dpkg -P crowdsec >/dev/null 2>&1
	rm -rf /etc/crowdsec /etc/apt/sources.list.d/warden-crowdsec.list /etc/apt/keyrings/warden-crowdsec.asc /etc/apt/preferences.d/warden-crowdsec
	return 0
}

new_token() {
	printf '%s' "$TOKEN" >/var/lib/warden-hub/test-token
	chown warden /var/lib/warden-hub/test-token
	systemctl restart warden-hub
	wait_for 20 test -s /var/lib/warden-hub/ca.fingerprint
	wait_for 20 /usr/bin/curl -fsS https://localhost/
}

one_liner() { # token
	fingerprint=$(cat /var/lib/warden-hub/ca.fingerprint)
	# The command the UI shows, and a failing curl must fail the test.
	PATH=$T/shims:$PATH sh -c 'curl -fsSL -o /dev/null https://localhost/install.sh || exit 1
		curl -fsSL https://localhost/install.sh | sh -s -- --token "$1" --ca-fingerprint "$2"' sh "$1" "$fingerprint"
}

units_report() {
	echo "--- systemd-analyze verify"
	for u in warden-agent warden-agent-safe warden-fw-boot warden-hub warden-signer litestream; do
		systemd-analyze verify /etc/systemd/system/$u.service 2>&1 | grep -i warden
		systemd-analyze verify /etc/systemd/system/$u.service 2>&1 | grep -i litestream
	done
	echo "--- systemd-analyze security"
	for u in warden-agent warden-agent-safe warden-fw-boot warden-hub warden-signer litestream; do
		systemd-analyze security $u.service 2>/dev/null | tail -n 1
	done
}

# OrbStack puts a drop-in on every service that switches sandboxing and
# credentials off. Mask it, or the units would be tested without any of it.
enforce_sandbox() {
	mkdir -p /etc/systemd/system/service.d
	for f in /run/systemd/system/service.d/*.conf; do
		[ -e "$f" ] || continue
		ln -sfn /dev/null "/etc/systemd/system/service.d/${f##*/}"
	done
	systemctl daemon-reload
}

install_phase() {
	mkdir -p $T /usr/local/lib/warden-test
	enforce_sandbox
	clean
	install -m 755 "$build/stub" /usr/local/lib/warden-test/stub
	shims
	fake_crowdsec
	fake_caddy

	mkdir -p /root/.ssh
	grep -qs warden-test-key /root/.ssh/authorized_keys ||
		echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJtestkeytestkeytestkeytestkeytestkeytestkeyAB warden-test-key' >>/root/.ssh/authorized_keys
	sha256sum /root/.ssh/authorized_keys >$T/authorized_keys.sha
	mkdir -p /run/sshd
	/usr/sbin/sshd -T >$T/sshd.before
	nft list tables | sort >$T/tables.before

	systemd-run --quiet --unit=wt-8080 nc -lk 127.0.0.1 8080

	check "install-hub" env PATH=$T/shims:"$PATH" sh "$build/release/install-hub.sh" --release-dir "$build/release" --domain localhost --tls internal
	check "install-hub again" env PATH=$T/shims:"$PATH" sh "$build/release/install-hub.sh" --release-dir "$build/release" --domain localhost --tls internal
	if ! wait_for 20 test -s /var/lib/stub-caddy/root.crt; then
		journalctl -u caddy --no-pager -n 20
		return
	fi
	install -m 644 /var/lib/stub-caddy/root.crt /usr/local/share/ca-certificates/warden-test.crt
	update-ca-certificates >/dev/null 2>&1
	new_token
	echo "--- the real hub under its unit"
	check "warden-hub serves the installer for its own address" wait_for 30 sh -c '/usr/bin/curl -fsS https://localhost/install.sh | grep -qx "HUB_URL=\"https://localhost\""'
	check "warden-hub serves the signed manifest" sh -c '/usr/bin/curl -fsS https://localhost/release/MANIFEST | grep -qx "warden-release v1"'
	check "warden-hub stays up" sh -c 'sleep 5; systemctl is-active warden-hub && [ "$(systemctl show -p NRestarts --value warden-hub)" = 0 ]'
	check "install-hub left a peer file" test -s /var/lib/warden-hub/peer.json
	check "Caddy is the trusted proxy" setting WARDEN_TRUSTED_PROXY=127.0.0.1
	check "agents are not behind a proxy" setting WARDEN_AGENTS_BEHIND_PROXY=false
	without_caddy
	pair_checks
	journalctl -u warden-hub -o cat --no-pager | grep -E '"level":"(WARN|ERROR)"' | sed 's/"time":"[^"]*",//' | cut -c1-200 | sort | uniq -c | head -10

	systemctl stop warden-hub
	install -m 755 "$build/stub" /usr/local/bin/warden-hub
	rm -f /var/lib/warden-hub/ca.pem
	new_token
	check "hub user reaches the signer socket" sh -c '/usr/bin/curl -fsS https://localhost/ | grep -q "signer 200" || { journalctl -u warden-signer -u warden-hub -o cat -n 6; exit 1; }'

	# Refusals leave nothing behind.
	/usr/bin/curl -fsSL https://localhost/install.sh >$T/install.sh
	head -c $(($(wc -c <$T/install.sh) / 2)) $T/install.sh | sh -s -- --token $TOKEN >/dev/null 2>&1
	head -c $(($(wc -c <$T/install.sh) - 3)) $T/install.sh | sh -s -- --token $TOKEN >/dev/null 2>&1
	check "truncated script does nothing" sh -c '[ ! -e /var/lib/warden-install ] && [ ! -e /etc/warden ]'

	rel=/usr/local/share/warden/release
	agent=$(cd $rel && ls warden-agent-linux-"$(uname -m | sed 's/aarch64/arm64/; s/x86_64/amd64/')")
	cp $rel/$agent $T/agent.good
	echo tampered >>$rel/$agent
	one_liner $TOKEN >$T/tamper.log 2>&1
	check "tampered binary refused" grep -q "does not match the signed manifest" $T/tamper.log
	cp $T/agent.good $rel/$agent
	cp $rel/MANIFEST $T/manifest.good
	sed -i 's/^version .*/version 9.0.0/' $rel/MANIFEST
	one_liner $TOKEN >$T/sig.log 2>&1
	check "changed manifest refused" grep -q "signature is wrong" $T/sig.log
	cp $T/manifest.good $rel/MANIFEST
	check "nothing installed after refusals" absent /usr/local/bin/warden-agent

	one_liner wrongtoken123 >$T/wrong.log 2>&1
	check "wrong token fails enrollment" grep -q "enrollment failed" $T/wrong.log
	check "failed enrollment leaves sshd alone" absent /etc/ssh/sshd_config.d/60-warden.conf

	new_token
	: >$T/exposed
	( while [ ! -e $T/done ]; do
		for f in /proc/[0-9]*/cmdline; do
			c=$(cat "$f" 2>/dev/null | tr '\0' ' ')
			case $c in *--verified*$TOKEN* | */usr/local/bin/warden-agent*$TOKEN*) echo "$c" >>$T/exposed ;; esac
		done
	done ) &
	sampler=$!
	one_liner $TOKEN >$T/install.log 2>&1
	rc=$?
	touch $T/done
	wait $sampler
	rm -f $T/done
	sed 's/^/    /' $T/install.log
	check "one-line install" test $rc = 0
	check "token not in the arguments after verification" test ! -s $T/exposed
	check "token not printed" sh -c "! grep -q $TOKEN $T/install.log"
	check "token not in the journal" sh -c "! journalctl -b --no-pager | grep -q $TOKEN"
	check "work directory removed" absent /var/lib/warden-install
	check "agent active" active warden-agent
	check "warden-fw-boot active" active warden-fw-boot
	check "CrowdSec moved off port 8080" grep -q 'WARDEN_CROWDSEC_URL=http://127.0.0.1:8180' /etc/warden/agent.env
	check "bouncer key mode 0600" test "$(stat -c %a /etc/warden/crowdsec-bouncer.key)" = 600
	check "collections installed" grep -q 'crowdsecurity/sshd crowdsecurity/traefik' $T/cscli.log
	check "journal acquisition added" test -s /etc/crowdsec/acquis.d/warden-sshd.yaml
	check "sshd trusts the Warden CA" sh -c '/usr/sbin/sshd -T | grep -qx "trustedusercakeys /etc/ssh/warden/ca.pub"'
	check "sshd principals per server" sh -c '/usr/sbin/sshd -T | grep -qx "authorizedprincipalsfile /etc/ssh/warden/principals/%u"'
	check "sshd logs certificates" sh -c '/usr/sbin/sshd -T | grep -qx "loglevel VERBOSE"'
	check "CA key written by the agent" wait_for 20 test -s /etc/ssh/warden/ca.pub
	check "principals directory for the agent" test -d /etc/ssh/warden/principals
	check "release key installed" test -s /etc/warden/release.pub
	check "authorized_keys untouched" sha256sum -c $T/authorized_keys.sha
	check "observing" nft list table inet warden
	check "nothing is dropped (observe)" sh -c '! nft list table inet warden | grep -qw drop'

	pid=$(main_pid)
	check "second run succeeds" one_liner $TOKEN
	check "second run does not restart the agent" test "$pid" -gt 1 -a "$(main_pid)" = "$pid"

	echo 9.9.9 >/etc/warden/version
	one_liner $TOKEN >$T/down.log 2>&1
	check "older release refused" grep -q "older than the installed" $T/down.log
	echo 0.0.1 >/etc/warden/version

	units_report

	# Give the real watchers time, with something for them to see.
	printf '* * * * * root true\n' >/etc/cron.d/warden-install-test
	sleep 30
	rm -f /etc/cron.d/warden-install-test
	echo "--- agent log (warnings and errors)"
	journalctl -u warden-agent --no-pager -o cat | grep -E 'level=(WARN|ERROR)' | sed 's/time=[^ ]* //' | sort | uniq -c | head -40
	echo "--- agent status"
	/usr/local/bin/warden-agent status 2>&1 | head -50
	echo "--- agent memory"
	systemctl show -p MemoryCurrent --value warden-agent
	echo "--- events in the spool"
	grep -rahoE '(job|file|port|agent|login|process)\.[a-z_]+' /var/lib/warden/spool | sort | uniq -c | head -20
	check "no sandbox refusals in the agent log" sh -c '! journalctl -u warden-agent --no-pager | grep -iE "permission denied|operation not permitted|read-only file system"'

	# A hung agent is restarted by the watchdog.
	systemctl reset-failed warden-agent
	pid=$(main_pid)
	# Signalling PID 0 would stop this whole process group.
	if [ "${pid:-0}" -le 1 ]; then
		echo "FAIL no running agent; the remaining checks are skipped"
		failures=$((failures + 1))
		return
	fi
	kill -STOP "$pid"
	check "watchdog restarts a hung agent" wait_for 150 sh -c "p=\$(systemctl show -p MainPID --value warden-agent); [ \$p != $pid ] && [ \$p != 0 ] && systemctl is-active warden-agent"

	# Three deaths lead to safe mode.
	systemctl reset-failed warden-agent
	systemctl restart warden-agent
	for i in 1 2 3; do
		wait_for 30 active warden-agent
		systemctl kill -s KILL warden-agent 2>/dev/null
		sleep 2
	done
	check "safe mode after repeated deaths" wait_for 60 active warden-agent-safe
	check "safe mode stays up" sh -c 'sleep 5; systemctl is-active warden-agent-safe'
	check "installer brings the agent back" one_liner $TOKEN
	check "agent active again" active warden-agent
	check "safe mode stopped" sh -c '! systemctl is-active warden-agent-safe'

	# A confirmed firewall for the reboot.
	/usr/local/lib/warden-test/stub spec /var/lib/warden/firewall/confirmed.pb
}

after_reboot_phase() {
	check "sandboxing is enforced" sh -c '! systemd-run --quiet --pipe --wait -p ProtectSystem=strict /usr/bin/touch /etc/warden-sandbox-probe'
	enforce_sandbox
	check "firewall loaded after reboot" wait_for 30 nft list table inet warden
	check "warden-fw-boot succeeded" active warden-fw-boot
	echo "--- boot order"
	journalctl -b --no-pager -o short-monotonic | grep -E 'Warden firewall at boot|network-pre|Reached target.*Network' | head -8
	check "agent active after reboot" wait_for 60 active warden-agent

	PATH=$T/shims:$PATH /usr/local/sbin/warden-uninstall >$T/uninstall.log 2>&1
	rc=$?
	sed 's/^/    /' $T/uninstall.log
	check "uninstall" test $rc = 0
	check "firewall tables as before" sh -c "nft list tables | sort | grep warden && exit 1; true"
	mkdir -p /run/sshd
	check "sshd settings as before" sh -c "/usr/sbin/sshd -T | cmp - $T/sshd.before"
	check "authorized_keys untouched" sha256sum -c $T/authorized_keys.sha
	for p in /usr/local/bin/warden-agent /usr/local/bin/warden-fw /etc/warden /var/lib/warden /etc/ssh/warden \
		/etc/systemd/system/warden-agent.service /etc/systemd/system/warden-fw-boot.service \
		/etc/crowdsec/acquis.d/warden-sshd.yaml /usr/local/sbin/warden-uninstall; do
		check "removed $p" absent $p
	done
	check "CrowdSec kept" dpkg -s crowdsec

	# An sshd that already uses certificates is left alone.
	echo 'TrustedUserCAKeys /etc/ssh/someone-else.pub' >/etc/ssh/sshd_config.d/10-warden-test.conf
	new_token
	one_liner $TOKEN >$T/conflict.log 2>&1
	check "install with an existing CA succeeds" test $? = 0
	check "terminal skipped with a message" grep -q "web terminal is NOT set up" $T/conflict.log
	check "no fragment written" absent /etc/ssh/sshd_config.d/60-warden.conf
	sleep 5
	check "no SSH directories without the terminal" absent /etc/ssh/warden
	check "uninstall with --remove-crowdsec" env PATH=$T/shims:"$PATH" /usr/local/sbin/warden-uninstall --remove-crowdsec
	check "CrowdSec removed" sh -c '! dpkg -s crowdsec'
	check "their sshd setting kept" test -s /etc/ssh/sshd_config.d/10-warden-test.conf
	rm -f /etc/ssh/sshd_config.d/10-warden-test.conf
	systemctl stop wt-8080 2>/dev/null
}

case $phase in
lib) return 0 2>/dev/null ;;
install) install_phase ;;
after-reboot) after_reboot_phase ;;
*) exit 2 ;;
esac
echo "$phase: $failures failure(s)"
[ $failures = 0 ]
