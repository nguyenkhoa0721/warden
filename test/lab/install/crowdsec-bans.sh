#!/bin/sh
# Decisions and brute force against the installed CrowdSec and agent; sourced by
# inside-crowdsec.sh, or run alone on a machine it left installed.
#   sh crowdsec-bans.sh BUILD_DIR
if ! command -v check >/dev/null 2>&1; then
	dir=$(dirname "$0")
	build=$1
	set -- lib "$build"
	. "$dir/inside.sh"
	mkdir -p $T
fi

ATTACKER=198.51.100.2
in_set() { nft list set inet warden "$1" 2>/dev/null | grep -q "$2"; }
not_in_set() { ! in_set "$@"; }
reach() { ip netns exec wt-attacker nc -w 3 -z 198.51.100.1 22; }
unreachable_() { ! reach; }
since() { echo $(($(date +%s) - $1)); }
timed() { # description, seconds, command...
	what=$1
	n=$2
	shift 2
	start=$(date +%s)
	check "$what" wait_for "$n" "$@"
	echo "    after $(since "$start") s"
}

attacker() {
	ip netns del wt-attacker 2>/dev/null
	ip netns add wt-attacker
	ip link add wt-host type veth peer name wt-peer netns wt-attacker
	ip addr add 198.51.100.1/24 dev wt-host
	ip link set wt-host up
	ip -n wt-attacker addr add $ATTACKER/24 dev wt-peer
	ip -n wt-attacker link set wt-peer up
}

brute_force() { # attempts
	i=0
	while [ $i -lt "$1" ]; do
		i=$((i + 1))
		ip netns exec wt-attacker ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
			-o ConnectTimeout=2 "intruder$i@198.51.100.1" true >/dev/null 2>&1
	done
}

attacker
cscli decisions delete --all >/dev/null 2>&1

echo "--- enforce mode"
systemctl stop warden-agent
/usr/local/lib/warden-test/stub spec /var/lib/warden/firewall/confirmed.pb enforce
systemctl restart warden-fw-boot
systemctl start warden-agent
check "firewall enforces bans" wait_for 30 sh -c 'nft list table inet warden | grep -q "@ban4 drop"'
check "attacker reaches sshd before the ban" wait_for 10 reach

echo "--- decisions from cscli"
cscli decisions add --ip 203.0.113.50 --duration 10m >/dev/null 2>&1
timed "a decision arrives as a ban" 40 in_set ban4 203.0.113.50
cscli decisions delete --ip 203.0.113.50 >/dev/null 2>&1
timed "its removal lifts the ban" 40 not_in_set ban4 203.0.113.50
cscli decisions add --range 203.0.113.128/25 --duration 10m >/dev/null 2>&1
timed "a range arrives" 40 in_set bannet4 203.0.113.128/25
cscli decisions add --ip 2001:db8::bad --duration 10m >/dev/null 2>&1
timed "an IPv6 decision arrives" 40 in_set ban6 2001:db8::bad
cscli decisions add --ip 203.0.113.60 --duration 40s >/dev/null 2>&1
timed "a short decision arrives" 40 in_set ban4 203.0.113.60
timed "and expires" 60 not_in_set ban4 203.0.113.60
cscli decisions add --ip $ATTACKER --duration 10m >/dev/null 2>&1
timed "a banned source is cut off" 40 unreachable_
cscli decisions delete --all >/dev/null 2>&1
timed "and let in again" 40 reach
check "all bans gone" wait_for 40 not_in_set bannet4 203.0.113.128/25

echo "--- CrowdSec stopped and started"
cscli decisions add --ip 203.0.113.70 --duration 10m >/dev/null 2>&1
check "ban in place" wait_for 40 in_set ban4 203.0.113.70
systemctl stop crowdsec
sleep 25
check "the ban stays while CrowdSec is down" in_set ban4 203.0.113.70
check "the agent stays up" active warden-agent
systemctl start crowdsec
cscli decisions add --ip 203.0.113.71 --duration 10m >/dev/null 2>&1
# The agent backs off after failures.
timed "new bans arrive again" 320 in_set ban4 203.0.113.71
check "the old ban is still there" in_set ban4 203.0.113.70
cscli decisions delete --all >/dev/null 2>&1
check "bans lifted" wait_for 40 not_in_set ban4 203.0.113.71

echo "--- sshd brute force"
start=$(date +%s)
brute_force 12
echo "    12 attempts took $(since "$start") s"
timed "sshd collection decides to ban the attacker" 60 sh -c "cscli decisions list -o raw | grep -q 'ssh.*$ATTACKER\|$ATTACKER.*ssh'"
cscli decisions list -o raw | sed 's/^/    /' | head -5
timed "the agent bans it" 40 in_set ban4 $ATTACKER
check "the attacker is cut off" unreachable_
cscli decisions delete --all >/dev/null 2>&1
check "unbanned" wait_for 40 reach

echo "bans: $failures failure(s)"
