#!/bin/sh
# Builds the real binaries and a signed release, and runs the end-to-end suite
# on a disposable OrbStack machine that is yours.
#   test/lab/e2e/run.sh [machine] [-test.run=Name ...]
# Nothing is downloaded. KEEP=1 leaves the environment up afterwards (node.sh
# destroy removes it); SKIP_BUILD=1 reuses the last build.
set -eu
cd "$(dirname "$0")/../../.."
repo=$PWD
machine=${1:-warden-lab}
[ $# -gt 0 ] && shift
build="$repo/test/lab/e2e/.build"
trap '[ "${KEEP:-0}" = 1 ] || rm -rf "$repo/test/lab/e2e/.build"' EXIT
trap 'exit 1' INT TERM
arch=$(orb -m "$machine" uname -m </dev/null | sed 's/aarch64/arm64/; s/x86_64/amd64/')
export GOPROXY=off
if [ "${SKIP_BUILD:-0}" != 1 ] || [ ! -d "$build/release" ]; then
	rm -rf "$build"
	mkdir -p "$build"
	go run ./deploy/release keygen "$build/key"
	VERSION=0.0.1 RELEASE_PUBKEY="$build/key/release.pub" deploy/release/build.sh "$build/release"
	go run ./deploy/release sign -key "$build/key/release.key" -version 0.0.1 "$build/release"
fi
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -c -tags lab -o "$build/e2e.test" ./test/lab/e2e
# The shared folder shows a file just written on the Mac with a short delay.
sum=$(wc -c <"$build/e2e.test" | tr -d ' ')
i=0
until [ "$(orb -m "$machine" stat -c %s "$build/e2e.test" 2>/dev/null </dev/null)" = "$sum" ]; do
	i=$((i + 1))
	[ $i -lt 50 ] || break
	sleep 0.2
done
sleep 1
suite() { # PAIR, test flags
	pair=$1
	shift
	orb -m "$machine" -u root -w "$repo/test/lab/e2e" env KEEP="${KEEP:-0}" BUILD="$build" PAIR="$pair" \
		"$build/e2e.test" -test.v -test.timeout=60m "$@" </dev/null
}
# The two-hub scenario installs its own hubs, so it needs its own network:
# PAIR=1 selects it, and a run of everything does both.
if [ -n "${PAIR:-}" ]; then
	suite "$PAIR" -test.run=Test11 "$@"
elif [ $# -gt 0 ]; then
	suite "" "$@"
else
	status=0
	suite "" || status=1
	suite 1 -test.run=Test11 || status=1
	exit $status
fi
