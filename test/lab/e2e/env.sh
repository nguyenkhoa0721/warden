#!/bin/sh
# The lab network, inside the lab machine. Run as root.
#
#   env.sh up BUILD     create the network and boot the hub and server nodes
#   env.sh down         remove everything
#
#   wle2e-inet   the "internet": bridge br-pub 203.0.113.0/24 and the private
#                network br-priv 10.20.0.0/24
#   hub .10   web .21   app .22 (10.20.0.22)   db .23 (10.20.0.23)   relay .24
#   natgw .30 with nat 192.168.50.2 behind it
#   attacker .66   admin .5 (the person; the tests run here)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
N=$here/node.sh
P=wle2e
BASE=/run/wle2e

ns() { ip netns add $P-$1; ip -n $P-$1 link set lo up; }
# plug NS IFACE BRIDGE ADDR
plug() {
	v=$P-$1-$2
	v=v$(echo "$v" | md5sum | cut -c1-10)
	ip -n $P-inet link add $v type veth peer name $2 netns $P-$1
	ip -n $P-inet link set $v master $3 up
	ip -n $P-$1 addr add $4 dev $2
	ip -n $P-$1 link set $2 up
}

network() {
	ns inet
	for b in br-pub br-priv; do
		ip -n $P-inet link add $b type bridge
		ip -n $P-inet link set $b up
	done
	ip -n $P-inet addr add 203.0.113.1/24 dev br-pub
	for h in ${PAIR:+hubb:11} hub:10 web:21 app:22 db:23 relay:24 natgw:30 attacker:66 admin:5; do
		ns ${h%:*}
		plug ${h%:*} eth0 br-pub 203.0.113.${h#*:}/24
		ip -n $P-${h%:*} route add default via 203.0.113.1
	done
	plug app eth1 br-priv 10.20.0.22/24
	plug db eth1 br-priv 10.20.0.23/24
	ns nat
	ip -n $P-natgw link add lan0 type veth peer name eth0 netns $P-nat
	ip -n $P-natgw addr add 192.168.50.1/24 dev lan0
	ip -n $P-natgw link set lan0 up
	ip -n $P-nat addr add 192.168.50.2/24 dev eth0
	ip -n $P-nat link set eth0 up
	ip -n $P-nat route add default via 192.168.50.1
	ip netns exec $P-natgw sysctl -qw net.ipv4.ip_forward=1
	ip netns exec $P-natgw nft 'table ip nat { chain post { type nat hook postrouting priority 100; oifname "eth0" masquerade; }; }'
	ip netns exec $P-hub sysctl -qw net.ipv4.ip_unprivileged_port_start=0
	[ -z "${PAIR:-}" ] || ip netns exec $P-hubb sysctl -qw net.ipv4.ip_unprivileged_port_start=0
}

# in_node NAME COMMAND...
in_node() {
	n=$1
	shift
	nsenter -t "$(sh $N pid $n)" -a "$@" </dev/null
}

webca() {
	d=$BASE/webca
	mkdir -p $d
	openssl req -x509 -newkey ed25519 -nodes -days 2 -subj "/CN=wle2e web CA" -keyout $d/ca.key -out $d/ca.pem 2>/dev/null
	openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=hub.warden.test" -keyout $d/hub.key -out $d/hub.csr 2>/dev/null
	printf 'subjectAltName=DNS:hub.warden.test,DNS:a.hub.warden.test,DNS:b.hub.warden.test,IP:203.0.113.10,IP:203.0.113.11\nextendedKeyUsage=serverAuth\n' >$d/ext
	openssl x509 -req -in $d/hub.csr -CA $d/ca.pem -CAkey $d/ca.key -CAcreateserial -days 2 -extfile $d/ext -out $d/hub.pem 2>/dev/null
}

# common NAME: what every node has, before it boots.
common() {
	sh $N prepare $1
	r=$BASE/$1/root
	printf '127.0.0.1 localhost %s\n203.0.113.10 hub.warden.test a.hub.warden.test\n203.0.113.11 b.hub.warden.test\n' $1 >$r/etc/hosts
	cp $BASE/webca/ca.pem $r/usr/local/share/ca-certificates/wle2e.crt
	# A fixed path, so the tests can find what they copied in.
	mkdir -p $r/opt/wle2e
}

# What a server has that the lab machine cannot download: a stand-in for
# CrowdSec, so that the real installer runs to its end.
stubs() {
	r=$BASE/$1/root
	cat >$r/usr/local/sbin/dpkg-query <<'END'
#!/bin/sh
case "$*" in *crowdsec) printf 'install ok installed'; exit 0 ;; esac
exec /usr/bin/dpkg-query "$@"
END
	cat >$r/usr/local/sbin/cscli <<'END'
#!/bin/sh
case "$1 $2" in "bouncers add") echo wle2e-bouncer-key ;; esac
END
	chmod 755 $r/usr/local/sbin/dpkg-query $r/usr/local/sbin/cscli
	mkdir -p $r/etc/crowdsec/acquis.d
	echo 'url: http://127.0.0.1:8080' >$r/etc/crowdsec/local_api_credentials.yaml
	cp $BUILD/e2e.test $r/opt/wle2e/stub
	printf '[Service]\nEnvironment=WLE2E_ROLE=lapi\nExecStart=/opt/wle2e/stub\nRestart=always\n[Install]\nWantedBy=multi-user.target\n' >$r/etc/systemd/system/crowdsec.service
}

hub() {
	common hub
	r=$BASE/hub/root
	for p in warden-hub warden-signer; do
		install -m 0755 $BUILD/release/$p-linux-$ARCH $r/usr/local/bin/$p
		cp $BUILD/release/$p.service $r/etc/systemd/system/
	done
	mkdir -p $r/usr/local/share/warden/release $r/etc/warden-hub $r/etc/warden-signer
	cp $BUILD/release/* $r/usr/local/share/warden/release/
	chmod -R go+rX $r/usr/local/share/warden
	cp $BASE/webca/hub.pem $BASE/webca/hub.key $r/etc/warden-hub/
	sh $N boot hub
	in_node hub sh -ec '
		update-ca-certificates >/dev/null 2>&1
		getent group warden-sock >/dev/null || groupadd --system warden-sock
		id warden >/dev/null 2>&1 || useradd --system --user-group --home-dir /var/lib/warden-hub --shell /usr/sbin/nologin warden
		id warden-signer >/dev/null 2>&1 || useradd --system --gid warden-sock --home-dir /var/lib/warden-signer --shell /usr/sbin/nologin warden-signer
		chmod 0750 /etc/warden-hub; chgrp warden /etc/warden-hub; chmod 0700 /etc/warden-signer
		chgrp warden /etc/warden-hub/hub.key /etc/warden-hub/hub.pem; chmod 0640 /etc/warden-hub/hub.key /etc/warden-hub/hub.pem
		install -d -o warden -g warden -m 0700 /var/lib/warden-hub
		install -d -o warden-signer -g warden-sock -m 0700 /var/lib/warden-signer
		(umask 077; head -c 32 /dev/urandom >/etc/warden-hub/master-key; head -c 32 /dev/urandom >/etc/warden-signer/master-key)
		printf "WARDEN_RP_ID=hub.warden.test\nWARDEN_ORIGIN=https://hub.warden.test\n" >/etc/warden-signer/signer.env
		cat >/etc/warden-hub/hub.env <<ENV
WARDEN_PUBLIC_URL=https://hub.warden.test
WARDEN_RP_ID=hub.warden.test
WARDEN_HTTP_LISTEN=:443
WARDEN_TLS_CERT=/etc/warden-hub/hub.pem
WARDEN_TLS_KEY=/etc/warden-hub/hub.key
WARDEN_AGENT_LISTEN=:8443
WARDEN_ENROLL_LISTEN=:8444
WARDEN_STATE_DIR=/var/lib/warden-hub
WARDEN_SIGNER_SOCKET=/run/warden-signer/signer.sock
WARDEN_ROLE=primary
WARDEN_ADMIN_CIDRS=203.0.113.5/32
ENV
		chmod 0640 /etc/warden-hub/hub.env; chgrp warden /etc/warden-hub/hub.env
		systemd-run --quiet --pipe --wait --collect -p User=warden-signer -p Group=warden-sock \
			-p LoadCredential=master-key:/etc/warden-signer/master-key \
			-p StateDirectory=warden-signer -p StateDirectoryMode=0700 -p UMask=0077 \
			/usr/local/bin/warden-signer init >/root/setup-code
		systemctl daemon-reload
		systemctl enable --quiet --now warden-signer warden-hub
	'
}

# A machine an operator installs a hub on by hand, for the two-hub scenario:
# the release directory, Litestream, and a stand-in for Caddy, which the lab
# cannot download. The test runs install-hub.sh as docs/operations.md says.
pairhub() {
	common $1
	r=$BASE/$1/root
	mkdir -p $r/root/release $r/etc/caddy
	cp $BUILD/release/* $r/root/release/
	cp $BASE/webca/hub.pem $r/root/web.pem
	cp $BASE/webca/hub.key $r/root/web.key
	install -m 0755 /opt/warden-test/litestream/litestream $r/usr/bin/litestream
	cp $BUILD/e2e.test $r/opt/wle2e/stub
	printf '#!/bin/sh\nWLE2E_ROLE=caddy exec /opt/wle2e/stub "$@"\n' >$r/usr/bin/caddy
	chmod 755 $r/usr/bin/caddy
	echo '# The Caddyfile is an easy way (stand-in)' >$r/etc/caddy/Caddyfile
	printf '[Service]\nUser=caddy\nExecStart=/usr/bin/caddy run --config /etc/caddy/Caddyfile\nRestart=always\n[Install]\nWantedBy=multi-user.target\n' >$r/etc/systemd/system/caddy.service
	sh $N boot $1
	in_node $1 sh -ec 'update-ca-certificates >/dev/null 2>&1; id caddy >/dev/null 2>&1 || useradd --system --user-group --no-create-home caddy; systemctl daemon-reload'
}

server() {
	common $1
	stubs $1
	sh $N boot $1
	in_node $1 sh -ec 'update-ca-certificates >/dev/null 2>&1; systemctl daemon-reload; systemctl enable --quiet --now crowdsec'
	# Ubuntu 24.04 starts sshd from a socket; some servers run the service.
	case $1 in
	web | app) in_node $1 sh -ec 'systemctl enable --quiet --now ssh.socket' ;;
	*) in_node $1 sh -ec 'systemctl disable --quiet --now ssh.socket; systemctl enable --quiet --now ssh.service' ;;
	esac
}

case $1 in
up)
	BUILD=$2
	ARCH=$(uname -m | sed 's/aarch64/arm64/; s/x86_64/amd64/')
	sh $N destroy
	network
	mkdir -p $BASE
	mountpoint -q $BASE || mount -t tmpfs -o size=3g,mode=0700 wle2e $BASE
	webca
	if [ -n "${PAIR:-}" ]; then
		pairhub hub
		pairhub hubb
		for s in web app db relay; do server $s; done
	else
		hub
		for s in web app db relay nat; do server $s; done
	fi
	;;
down)
	sh $N destroy
	;;
*) echo "usage: env.sh up BUILD | down" >&2; exit 2 ;;
esac
