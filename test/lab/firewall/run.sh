#!/bin/sh
# Builds the firewall lab tests and runs them on a disposable OrbStack machine.
#   test/lab/firewall/run.sh [machine] [-test.run=Name ...]
set -eu
cd "$(dirname "$0")/../../.."
machine=${1:-warden-lab}
[ $# -gt 0 ] && shift
out="$PWD/test/lab/firewall/.build"
trap 'rm -rf "$out"' EXIT
mkdir -p "$out"
export CGO_ENABLED=0 GOOS=linux
GOARCH=$(orb -m "$machine" uname -m | sed 's/aarch64/arm64/; s/x86_64/amd64/')
export GOARCH
go build ${GOFLAGS_LAB:-} -o "$out/warden-fw" ./cmd/warden-fw
go test ${GOFLAGS_LAB:-} -c -tags lab -o "$out/lab.test" ./test/lab/firewall
run() { orb -m "$machine" -u root env WARDEN_FW="$out/warden-fw" "$@"; }
run "$out/lab.test" -test.v -test.timeout=10m "$@"
# Docker lives in the machine's own namespace, so its test runs separately.
[ $# -gt 0 ] || run WFW_HOST=1 "$out/lab.test" -test.v -test.timeout=10m -test.run=Docker
