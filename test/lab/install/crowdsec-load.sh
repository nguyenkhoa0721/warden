#!/bin/sh
# Memory and CPU of CrowdSec and the agent, idle and while 50 addresses try
# passwords. Sourced by inside-crowdsec.sh after crowdsec-bans.sh.

cg() { echo /sys/fs/cgroup/system.slice/"$1".service; }
cpu_us() { awk '$1 == "usage_usec" { print $2 }' "$(cg "$1")/cpu.stat"; }
mem() { cat "$(cg "$1")/memory.current"; }
anon() { awk '$1 == "anon" { print $2 }' "$(cg "$1")/memory.stat"; }

measure() { # label, command that keeps running while measured
	label=$1
	shift
	c0=$(cpu_us crowdsec) a0=$(cpu_us warden-agent) t0=$(date +%s%N)
	rm -f $T/samples $T/measured
	(while [ ! -e $T/measured ]; do
		echo "$(mem crowdsec) $(anon crowdsec) $(mem warden-agent) $(anon warden-agent)" >>$T/samples
		sleep 1
	done) &
	sampler=$!
	"$@"
	c1=$(cpu_us crowdsec) a1=$(cpu_us warden-agent) t1=$(date +%s%N)
	touch $T/measured
	wait $sampler
	awk -v l="$label" -v c=$((c1 - c0)) -v a=$((a1 - a0)) -v t=$(((t1 - t0) / 1000)) '
		{ for (i = 1; i <= 4; i++) if ($i > m[i]) m[i] = $i }
		END { M = 1048576
			printf "    %s, %d s: CrowdSec %.1f%% of a core, peak %.0f MB (anon %.0f MB); agent %.2f%% of a core, peak %.0f MB (anon %.0f MB)\n",
				l, t / 1e6, 100 * c / t, m[1] / M, m[2] / M, 100 * a / t, m[3] / M, m[4] / M }' $T/samples
}

many_attempts() {
	n=3
	pids=
	while [ $n -le 52 ]; do
		ip -n wt-attacker addr add 198.51.100.$n/24 dev wt-peer 2>/dev/null
		(i=0
		while [ $i -lt 12 ]; do
			i=$((i + 1))
			ip netns exec wt-attacker ssh -b 198.51.100.$n -o BatchMode=yes -o StrictHostKeyChecking=no \
				-o UserKnownHostsFile=/dev/null -o ConnectTimeout=2 "intruder@198.51.100.1" true >/dev/null 2>&1
		done) &
		pids="$pids $!"
		n=$((n + 1))
		# sshd refuses connections beyond its own limit of unauthenticated
		# ones. Wait for the attackers only, not for the sampler.
		[ $((n % 5)) != 0 ] || { wait $pids; pids=; }
	done
	[ -z "$pids" ] || wait $pids
	sleep 25
}

echo "--- resources"
systemctl restart crowdsec
sleep 60
measure idle sleep 120
cscli decisions delete --all >/dev/null 2>&1
measure "brute force" many_attempts
echo "    addresses banned: $(nft list set inet warden ban4 | grep -o '198\.51\.100\.[0-9]*' | sort -u | wc -l) of 50"
check "CrowdSec survived the brute force" active crowdsec
cscli decisions delete --all >/dev/null 2>&1
ip netns del wt-attacker 2>/dev/null
ip link del wt-host 2>/dev/null
