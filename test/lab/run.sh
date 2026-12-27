#!/bin/sh
# Builds every `//go:build lab` test for the machine's architecture and runs it
# there as root, then prints a summary. The machine must be disposable and yours.
#   test/lab/run.sh MACHINE [-test.run=Name ...]
# Packages that change global state (nftables, systemd units, processes) run one
# after another; the rest run in parallel with them.
set -eu
cd "$(dirname "$0")/../.."
repo=$PWD
[ $# -gt 0 ] || { echo "usage: test/lab/run.sh MACHINE [test flags]" >&2; exit 2; }
machine=$1
shift
out="$repo/test/lab/.build.$$"
trap 'rm -rf "$out"' EXIT
trap 'exit 1' INT TERM
mkdir -p "$out"
export CGO_ENABLED=0 GOOS=linux
GOARCH=$(orb -m "$machine" uname -m </dev/null | sed 's/aarch64/arm64/; s/x86_64/amd64/')
export GOARCH

# godbus: tests of the systemd adapter that carry this extra tag.
tags=lab,godbus
pkgs=$(grep -rlE --include='*_test.go' '^//go:build .*\blab\b' cmd internal test deploy | xargs -n1 dirname | sort -u)
[ -n "$pkgs" ] || { echo "no lab tests found" >&2; exit 1; }
go build -o "$out/warden-fw" ./cmd/warden-fw

serial_re='firewall|/watch|/respond'
name() { echo "$1" | tr / _; }
for p in $pkgs; do
	n=$(name "$p")
	if ! go test -c -tags $tags -o "$out/$n.test" "./$p" >"$out/$n.log" 2>&1; then
		echo build >"$out/$n.status"
	fi
done

run_one() { # package, further test flags
	p=$1
	shift
	n=$(name "$p")
	[ ! -e "$out/$n.status" ] || return 0
	[ -e "$out/$n.test" ] || { echo none >"$out/$n.status"; return 0; }
	if orb -m "$machine" -u root -w "$repo/$p" env WARDEN_FW="$out/warden-fw" \
		"$out/$n.test" -test.v -test.timeout=10m "$@" >"$out/$n.log" 2>&1 </dev/null; then
		echo ok >"$out/$n.status"
	else
		echo FAIL >"$out/$n.status"
	fi
}

for p in $pkgs; do
	echo "$p" | grep -qE "$serial_re" || run_one "$p" "$@" &
done
for p in $pkgs; do
	if echo "$p" | grep -qE "$serial_re"; then
		run_one "$p" "$@"
	fi
done
wait

status=0
for p in $pkgs; do
	n=$(name "$p")
	s=$(cat "$out/$n.status")
	passed=$(grep -c '^ *--- PASS' "$out/$n.log" || true)
	failed=$(grep -c '^ *--- FAIL' "$out/$n.log" || true)
	skipped=$(grep -c '^ *--- SKIP' "$out/$n.log" || true)
	printf '%-6s %-36s pass %s  fail %s  skip %s\n' "$s" "$p" "$passed" "$failed" "$skipped"
	case $s in
	ok | none) ;;
	*)
		status=1
		grep -E -A12 -e '--- FAIL|^panic:|^# ' "$out/$n.log" | head -60 || true
		tail -n 5 "$out/$n.log"
		;;
	esac
done
exit $status
