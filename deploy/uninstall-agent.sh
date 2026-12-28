#!/bin/sh
# Removes the Warden agent and puts networking back to what it is without
# Warden. CrowdSec stays unless --remove-crowdsec is given.
#   sudo warden-uninstall [--remove-crowdsec]
# Every path removed below is written out in full.
{
set -eu

say() { printf 'warden: %s\n' "$*"; }
warn() { printf 'warden: WARNING: %s\n' "$*" >&2; }

main() {
	remove_crowdsec=0
	for a in "$@"; do
		case $a in
		--remove-crowdsec) remove_crowdsec=1 ;;
		*) echo "usage: warden-uninstall [--remove-crowdsec]" >&2; exit 2 ;;
		esac
	done
	[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }

	# Stop everything that could put the firewall back, timers included.
	systemctl disable --now warden-agent.service warden-fw-boot.service 2>/dev/null || true
	systemctl stop warden-agent-safe.service 'warden-fw-rollback-*.timer' 'warden-fw-rollback-*.service' warden-agent-update-guard.timer warden-agent-update-guard.service 2>/dev/null || true

	# Only Warden's own tables and interface.
	failed=0
	for t in warden warden_isolate; do
		if nft list table inet "$t" >/dev/null 2>&1; then
			nft delete table inet "$t" || failed=1
		fi
	done
	if ip link show wg-warden >/dev/null 2>&1; then
		ip link delete wg-warden || failed=1
	fi
	[ $failed = 0 ] || { echo "warden: ERROR: cannot remove the firewall or wg-warden; nothing else was removed" >&2; exit 1; }
	say "firewall tables and WireGuard interface removed"

	f=/etc/ssh/sshd_config.d/60-warden.conf
	if [ -f $f ] && [ "$(head -n 1 $f)" = "# Managed by Warden." ]; then
		rm -f /etc/ssh/sshd_config.d/60-warden.conf
		[ -d /run/sshd ] || install -d -m 0755 /run/sshd
		if ! /usr/sbin/sshd -t; then
			warn "sshd -t fails for another reason; sshd was not reloaded"
		else
			# Debian calls the service ssh, others sshd.
			for u in ssh sshd; do
				if systemctl is-active --quiet $u.service; then
					systemctl reload $u || warn "could not reload sshd"
					break
				fi
			done
		fi
		say "sshd fragment removed"
	fi
	rm -rf /etc/ssh/warden

	if command -v cscli >/dev/null; then
		cscli bouncers delete warden-agent >/dev/null 2>&1 || true
	fi
	rm -f /etc/crowdsec/acquis.d/warden-*.yaml /etc/crowdsec/appsec-configs/warden-*.yaml
	if [ $remove_crowdsec = 1 ]; then
		if command -v apt-get >/dev/null; then
			DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 -y -q purge crowdsec
		elif command -v dnf >/dev/null; then
			dnf -q -y remove crowdsec
		elif command -v yum >/dev/null; then
			yum -q -y remove crowdsec
		elif command -v zypper >/dev/null; then
			zypper -q -n remove crowdsec
		else
			warn "remove the CrowdSec package yourself; its files stay"
			remove_crowdsec=0
		fi
	fi
	if [ $remove_crowdsec = 1 ]; then
		rm -rf /etc/crowdsec /var/lib/crowdsec
		rm -f /var/log/crowdsec.log /var/log/crowdsec_api.log
		# Forget the package's answers, such as the one about sharing.
		echo PURGE | debconf-communicate crowdsec >/dev/null 2>&1 || true
		rm -f /etc/apt/sources.list.d/warden-crowdsec.list /etc/apt/keyrings/warden-crowdsec.asc /etc/apt/preferences.d/warden-crowdsec
		rm -f /etc/yum.repos.d/warden-crowdsec.repo /etc/zypp/repos.d/warden-crowdsec.repo
		say "CrowdSec removed"
	elif command -v cscli >/dev/null; then
		systemctl restart crowdsec 2>/dev/null || true
		say "CrowdSec was left installed (--remove-crowdsec removes it)"
	fi

	rm -f /etc/systemd/system/warden-agent.service /etc/systemd/system/warden-agent-safe.service /etc/systemd/system/warden-fw-boot.service
	rm -f /usr/local/bin/warden-agent /usr/local/bin/warden-fw
	rm -f /usr/local/bin/warden-agent.prev /usr/local/bin/warden-fw.prev /usr/local/bin/.warden-update*
	# What approved removals set aside is the only copy of it.
	for d in quarantine removed-keys; do
		if [ -d "/var/lib/warden/$d" ]; then
			install -d -m 0700 /root/warden-kept
			cp -a "/var/lib/warden/$d/." "/root/warden-kept/$d.$(date +%s)"
			say "removed jobs and keys were copied to /root/warden-kept"
		fi
	done
	rm -rf /etc/warden /var/lib/warden /var/lib/warden-install /run/warden
	rm -f /run/warden-install.lock
	systemctl daemon-reload
	systemctl reset-failed 'warden-*' 2>/dev/null || true
	rm -f /usr/local/sbin/warden-uninstall
	say "removed. Trap files the agent placed, and workloads it froze, are not undone."
	say "Delete the server in the hub UI as well."
}

main "$@"
exit 0
}
