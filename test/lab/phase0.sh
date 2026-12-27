#!/usr/bin/env bash
# Phase 0: proves the prerouting filter design against real Docker networking.
# Run as root on a DISPOSABLE machine. Uses only documentation address ranges.
set -uo pipefail
pass=0; fail=0
ok()   { if [ "$2" = "$3" ]; then pass=$((pass+1)); echo "ok   $1"; else fail=$((fail+1)); echo "FAIL $1 (want $2, got $3)"; fi; }
try()  { ip netns exec "$1" curl -s -m 2 -o /dev/null ${4:-} "http://$2:$3/" && echo open || echo blocked; }
ctry() { docker exec "$1" busybox wget -q -T 2 -O /dev/null "http://$2:$3/" 2>/dev/null && echo open || echo blocked; }
cleanup() {
  nft delete table inet warden 2>/dev/null; nft delete table inet warden_isolate 2>/dev/null
  docker rm -f wl-web wl-db >/dev/null 2>&1; docker network rm wl-net >/dev/null 2>&1
  ip netns pids ext 2>/dev/null | xargs -r kill 2>/dev/null; [ -n "${HOSTPID:-}" ] && kill "$HOSTPID" 2>/dev/null
  ip netns del ext 2>/dev/null; ip link del wan0 2>/dev/null; true
}
trap cleanup EXIT; cleanup
command -v busybox >/dev/null || apt-get install -y -qq busybox-static >/dev/null 2>&1
if ! docker image inspect wl-busybox >/dev/null 2>&1; then
  d=$(mktemp -d); mkdir -p "$d/bin" "$d/www"; cp "$(command -v busybox)" "$d/bin/busybox"; ln -s busybox "$d/bin/sh"; echo hi > "$d/www/index.html"
  tar -C "$d" -c . | docker import - wl-busybox >/dev/null; rm -rf "$d"
fi
ip netns add ext; ip link add wan0 type veth peer name e0 netns ext
ip addr add 198.51.100.1/24 dev wan0; ip addr add 2001:db8::1/64 dev wan0 nodad; ip link set wan0 up
ip -n ext addr add 198.51.100.2/24 dev e0; ip -n ext addr add 198.51.100.3/24 dev e0; ip -n ext addr add 2001:db8::2/64 dev e0 nodad
ip -n ext link set e0 up; ip -n ext link set lo up
docker network create wl-net >/dev/null
run() { docker run -d --name "$1" --network wl-net -p "$2:80" wl-busybox busybox httpd -f -p 80 -h /www >/dev/null; }
run wl-web 8081; run wl-db 5432
python3 -m http.server 9000 >/dev/null 2>&1 & HOSTPID=$!
ip netns exec ext python3 -m http.server 7000 >/dev/null 2>&1 &
sleep 2
ok "baseline: docker db port is exposed"  open "$(try ext 198.51.100.1 5432)"

nft -f - <<'N'
table inet warden {
  set ban4 { type ipv4_addr; flags interval, timeout; }
  set trusted { type ifname; flags interval; elements = { "lo", "docker0", "br-*" } }
  set seen { type ipv4_addr . inet_proto . inet_service; flags dynamic, timeout; size 4096; timeout 7d; }
  chain pre {
    type filter hook prerouting priority -150; policy accept;
    iifname @trusted accept
    ct state established,related accept
    ip saddr @ban4 drop
    ct state invalid drop
    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept
    meta l4proto { icmp, ipv6-icmp } limit rate 50/second accept
    iifname "wan0" tcp dport 8081 accept
    iifname "wan0" ip saddr 198.51.100.3 tcp dport 5432 accept
    iifname "eth0" accept comment "lab uplink"
    counter drop
  }
}
N
ok "ruleset loads" 0 $?
ok "published web port allowed"                 open    "$(try ext 198.51.100.1 8081)"
ok "published db blocked for other source"      blocked "$(try ext 198.51.100.1 5432 '--interface 198.51.100.2')"
ok "published db allowed for chosen source"     open    "$(try ext 198.51.100.1 5432 '--interface 198.51.100.3')"
ok "host process port blocked"                  blocked "$(try ext 198.51.100.1 9000)"
ok "container egress works"                     open    "$(ctry wl-web 198.51.100.2 7000)"
ok "container to container works"               open    "$(ctry wl-web wl-db 80)"
ok "container hairpin via public ip works"      open    "$(ctry wl-web 198.51.100.1 8081)"
ok "ipv6 neighbour discovery works" 0 "$(ip netns exec ext ping -6 -c1 -W2 2001:db8::1 >/dev/null 2>&1; echo $?)"
docker restart wl-db >/dev/null; sleep 1
ok "db still blocked after container restart"   blocked "$(try ext 198.51.100.1 5432 '--interface 198.51.100.2')"
systemctl restart docker; docker start wl-web wl-db >/dev/null; sleep 2
ok "db still blocked after docker daemon restart" blocked "$(try ext 198.51.100.1 5432 '--interface 198.51.100.2')"
ok "web still open after docker daemon restart" open    "$(try ext 198.51.100.1 8081)"

slowclient() { ip netns exec ext python3 - "$1" <<'P'
import socket,sys,time
try:
    s=socket.create_connection(("198.51.100.1",8081),3); time.sleep(1.5); s.settimeout(2)
    s.sendall(b"GET / HTTP/1.0\r\n\r\n"); r="alive" if s.recv(10) else "cut"
except Exception: r="cut"
open(sys.argv[1],"w").write(r)
P
}
slowclient /tmp/wl-ctl
ok "control: slow connection survives without a ban" alive "$(cat /tmp/wl-ctl)"
# A ban must also cut connections that are already open.
slowclient /tmp/wl-ban &
P=$!; sleep 0.5; nft add element inet warden ban4 '{ 198.51.100.2 timeout 1h }'; conntrack -D -s 198.51.100.2 >/dev/null 2>&1; wait $P
ok "ban cuts an open connection" cut "$(cat /tmp/wl-ban)"
ok "banned source blocked on public port" blocked "$(try ext 198.51.100.1 8081 '--interface 198.51.100.2')"
nft flush set inet warden ban4

# Isolation: own table, all directions, container traffic included, only .3:22-style exceptions.
nft -f - <<'N'
table inet warden_isolate {
  chain pre {
    type filter hook prerouting priority -160; policy drop;
    iifname "lo" accept
    iifname "eth0" accept comment "lab uplink"
    ip saddr 198.51.100.3 tcp dport 9000 accept
  }
  chain through {
    type filter hook forward priority -160; policy drop;
  }
  chain out {
    type filter hook output priority -160; policy drop;
    oifname "lo" accept
    oifname "eth0" accept comment "lab uplink"
    ip daddr 198.51.100.3 tcp sport 9000 accept
  }
}
N
ok "isolation ruleset loads" 0 $?
ok "isolated: container egress cut"  blocked "$(ctry wl-web 198.51.100.2 7000)"
ok "isolated: host egress cut"       blocked "$(curl -s -m 2 -o /dev/null http://198.51.100.2:7000/ && echo open || echo blocked)"
ok "isolated: public web cut"        blocked "$(try ext 198.51.100.1 8081)"
nft delete table inet warden
ok "isolated: admin path survives"   open    "$(try ext 198.51.100.1 9000 '--interface 198.51.100.3')"
nft delete table inet warden_isolate
ok "released: container egress back" open    "$(ctry wl-web 198.51.100.2 7000)"
echo "passed=$pass failed=$fail"; [ "$fail" = 0 ]
