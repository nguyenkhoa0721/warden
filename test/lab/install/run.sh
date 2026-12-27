#!/bin/sh
# End-to-end install and uninstall test on a disposable OrbStack machine that
# you created for it (orb create ubuntu:noble warden-install). It needs
# openssh-server, nftables, curl and openssl there, and downloads nothing:
# Caddy and CrowdSec are stubs, and so is the hub once the real one has been
# installed and checked. warden-agent, warden-fw and warden-signer are real. In the machine it masks OrbStack's drop-in that turns
# systemd sandboxing off.
#   test/lab/install/run.sh MACHINE
# With "crowdsec" it installs the real CrowdSec instead: see inside-crowdsec.sh.
#   test/lab/install/run.sh MACHINE crowdsec
set -eu
cd "$(dirname "$0")/../../.."
repo=$PWD
case "$#:${2:-}" in
1: | 2:crowdsec) ;;
*) echo "usage: test/lab/install/run.sh MACHINE [crowdsec]" >&2; exit 2 ;;
esac
machine=$1
mode=${2:-}
build="$repo/test/lab/install/.build"
# KEEP=1 leaves the build and the signed release behind for a closer look.
trap '[ "${KEEP:-0}" = 1 ] || rm -rf "$repo/test/lab/install/.build"' EXIT
trap 'exit 1' INT TERM
rm -rf "$repo/test/lab/install/.build"
mkdir -p "$build"

arch=$(orb -m "$machine" uname -m </dev/null | sed 's/aarch64/arm64/; s/x86_64/amd64/')
export GOPROXY=off
go run ./deploy/release keygen "$build/key"
VERSION=0.0.1 RELEASE_PUBKEY="$build/key/release.pub" deploy/release/build.sh "$build/release"
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -o "$build/stub" ./test/lab/install/stub
# The real hub is installed and checked first. Enrolling needs a token that only
# a signed-in person gets, so a stub takes its place for the rest.
if [ -n "$mode" ] || [ ! -e "$build/release/warden-hub-linux-$arch" ]; then
	cp "$build/stub" "$build/release/warden-hub-linux-$arch"
fi
go run ./deploy/release sign -key "$build/key/release.key" -version 0.0.1 "$build/release"
go run ./deploy/release verify -pub "$build/key/release.pub" "$build/release"

inside() {
	orb -m "$machine" -u root sh "$repo/test/lab/install/inside.sh" "$1" "$build" </dev/null
}
if [ "$mode" = crowdsec ]; then
	CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -c -tags lab,godbus -o "$build/appsec.test" ./internal/agent/appsec
	orb -m "$machine" -u root sh "$repo/test/lab/install/inside-crowdsec.sh" "$build" </dev/null
	exit
fi
status=0
inside install || status=1
orb restart "$machine" </dev/null
inside after-reboot || status=1
[ $status = 0 ] && echo "install test: PASS" || echo "install test: FAIL"
exit $status
