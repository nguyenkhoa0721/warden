#!/bin/sh
# A node is a small machine inside the lab machine: its own network namespace,
# its own root filesystem (an overlay over the lab machine's, so no real file or
# account is ever changed) and its own systemd, so the shipped units, their
# sandbox and their timers run as on a server.
#
#   node.sh prepare NAME          mount the filesystem at $BASE/NAME/root
#   node.sh boot NAME             start systemd in the network namespace wle2e-NAME
#   node.sh stop NAME             power the node off; its filesystem stays
#   node.sh pid NAME              process ID of the node's systemd
#   node.sh destroy               stop every node and remove everything
set -eu
BASE=/run/wle2e
PREFIX=wle2e

# /sys/fs/cgroup is not mounted under "ip netns exec", so the ID is kept in a file.
pid_of() { cat $BASE/$1/pid 2>/dev/null || true; }

find_pid() {
	cg=/sys/fs/cgroup/system.slice/$PREFIX-$1.service/node/init.scope/cgroup.procs
	[ -r "$cg" ] && head -n 1 "$cg" || true
}

prepare() {
	name=$1
	d=$BASE/$name
	mkdir -p $BASE
	mountpoint -q $BASE || mount -t tmpfs -o size=3g,mode=0700 wle2e $BASE
	mkdir -p $d/up $d/work $d/root
	mount -t overlay overlay -o lowerdir=/,upperdir=$d/up,workdir=$d/work $d/root
	r=$d/root
	# Nothing of the lab machine's own services, Warden leftovers or identity.
	rm -rf $r/var/lib/warden $r/var/lib/warden-hub $r/var/lib/warden-signer $r/var/lib/private/warden* \
		$r/etc/warden $r/etc/warden-hub $r/etc/warden-signer $r/etc/ssh/warden $r/etc/ssh/sshd_config.d/60-warden.conf \
		$r/usr/local/bin/warden* $r/usr/local/sbin/warden* $r/usr/local/share/warden \
		$r/var/log/journal $r/var/spool/cron/crontabs/* $r/root/.ssh $r/etc/machine-id
	rm -rf $r/etc/systemd/system/warden* $r/etc/systemd/system/*.wants/*
	: >$r/etc/machine-id
	echo "$name" >$r/etc/hostname
	: >$r/etc/fstab
	for u in systemd-udevd.service systemd-udev-trigger.service systemd-udevd-kernel.socket systemd-udevd-control.socket \
		systemd-modules-load.service systemd-networkd.service systemd-networkd.socket systemd-networkd-wait-online.service \
		systemd-resolved.service systemd-timesyncd.service systemd-logind.service getty.target console-getty.service \
		systemd-binfmt.service systemd-sysctl.service systemd-firstboot.service systemd-hwdb-update.service \
		systemd-remount-fs.service docker.service docker.socket containerd.service snapd.service snapd.socket \
		systemd-tmpfiles-clean.timer apt-daily.timer apt-daily-upgrade.timer motd-news.timer e2scrub_all.timer fstrim.timer; do
		ln -sfn /dev/null $r/etc/systemd/system/$u
	done
	ln -sfn /usr/lib/systemd/system/multi-user.target $r/etc/systemd/system/default.target
	mkdir -p $r/etc/systemd/system/multi-user.target.wants
	for u in cron rsyslog; do
		[ ! -e $r/usr/lib/systemd/system/$u.service ] ||
			ln -sfn /usr/lib/systemd/system/$u.service $r/etc/systemd/system/multi-user.target.wants/$u.service
	done
}

# Runs inside fresh mount, PID, UTS and IPC namespaces.
inner() {
	r=$BASE/$1/root
	mount --make-rprivate /
	# The service cgroup has no processes of its own: the waiting parent is in
	# "launcher", systemd goes to "node", which becomes its cgroup root.
	cg=/sys/fs/cgroup/system.slice/$PREFIX-$1.service
	mkdir -p $cg/node
	echo $$ >$cg/node/cgroup.procs
	exec unshare --cgroup sh "$0" init "$1"
}

init() {
	r=$BASE/$1/root
	mount -t proc proc $r/proc
	mount -t sysfs -o ro,nosuid,nodev,noexec sysfs $r/sys
	mount -t cgroup2 -o nosuid,nodev,noexec cgroup2 $r/sys/fs/cgroup
	mount -t tmpfs -o mode=0755,size=128m tmpfs $r/run
	mount -t tmpfs -o mode=1777,size=256m tmpfs $r/tmp
	mount -t tmpfs -o mode=0755,size=4m tmpfs $r/dev
	for n in "null 1 3" "zero 1 5" "full 1 7" "random 1 8" "urandom 1 9" "tty 5 0" "kmsg 1 11"; do
		set -- $n
		mknod -m 0666 $r/dev/$1 c $2 $3
	done
	chmod 0600 $r/dev/kmsg
	mkdir -p $r/dev/pts $r/dev/shm $r/dev/net
	mount -t devpts -o newinstance,ptmxmode=0666,mode=0620,gid=5 devpts $r/dev/pts
	ln -s pts/ptmx $r/dev/ptmx
	ln -s /proc/self/fd $r/dev/fd
	mount -t tmpfs -o mode=1777,size=64m tmpfs $r/dev/shm
	hostname "$(cat $r/etc/hostname)"
	mkdir -p $r/.old
	cd $r
	pivot_root . .old
	cd /
	umount -l /.old
	rmdir /.old 2>/dev/null || true
	# systemd shares / only outside containers; credentials need it shared.
	mount --make-rshared /
	exec env -i container=wle2e PATH=/usr/sbin:/usr/bin:/sbin:/bin /usr/lib/systemd/systemd
}

boot() {
	name=$1
	self=$BASE/node.sh
	cp "$0" $self
	systemd-run --quiet --collect --unit=$PREFIX-$name -p Delegate=yes -p DelegateSubgroup=launcher -p MemoryAccounting=yes -p CPUAccounting=yes -p TasksAccounting=yes \
		-p KillMode=control-group -p TimeoutStopSec=5 \
		nsenter --net=/run/netns/$PREFIX-$name unshare --mount --pid --fork --uts --ipc --kill-child \
		sh $self inner $name
	n=0
	while :; do
		p=$(find_pid $name)
		echo "$p" >$BASE/$name/pid
		if [ -n "$p" ]; then
			state=$(nsenter -t $p -a systemctl is-system-running 2>/dev/null </dev/null || true)
			case $state in running | degraded) break ;; esac
		fi
		n=$((n + 1))
		[ $n -lt 300 ] || { echo "node $name did not boot" >&2; journalctl -u $PREFIX-$name --no-pager -n 40 >&2; exit 1; }
		sleep 0.1
	done
}

stop() {
	rm -f $BASE/$1/pid
	systemctl stop $PREFIX-$1.service >/dev/null 2>&1 || true
	systemctl reset-failed $PREFIX-$1.service >/dev/null 2>&1 || true
}

destroy() {
	for u in $(systemctl list-units --all --plain --no-legend "$PREFIX-*.service" | awk '{print $1}'); do
		systemctl stop "$u" >/dev/null 2>&1 || true
		systemctl reset-failed "$u" >/dev/null 2>&1 || true
	done
	for ns in $(ip netns list | awk '{print $1}' | grep "^$PREFIX-" || true); do
		for p in $(ip netns pids $ns); do kill -9 $p 2>/dev/null || true; done
		ip netns del $ns
	done
	for m in $BASE/*/root; do
		[ -d "$m" ] && umount -R -l "$m" 2>/dev/null || true
	done
	mountpoint -q $BASE && umount -l $BASE || true
	rmdir $BASE 2>/dev/null || true
}

cmd=$1
shift
case $cmd in
prepare | boot | stop | destroy | inner | init) $cmd "$@" ;;
pid) pid_of "$1" ;;
*) echo "usage: node.sh prepare|boot|stop|pid NAME, or destroy" >&2; exit 2 ;;
esac
