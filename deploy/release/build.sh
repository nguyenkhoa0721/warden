#!/bin/sh
# Builds the files of a release into an empty directory. Sign it afterwards, on
# the machine that holds the offline key:
#   go run ./deploy/release sign -key release.key -version VERSION dist/release
#
#   VERSION=0.1.0 RELEASE_PUBKEY=release.pub deploy/release/build.sh [OUT]
#
# The same source, Go version and VERSION give byte-identical binaries.
# REQUIRE_ALL=1 fails when a program is missing. Build the UI first (make web).
set -eu
: "${VERSION:?set VERSION}"
: "${RELEASE_PUBKEY:?set RELEASE_PUBKEY to the public key file}"
case $VERSION in *[!0-9A-Za-z.+~-]*) echo "bad VERSION" >&2; exit 1 ;; esac
pub=$(cat "$RELEASE_PUBKEY")
body=$(printf '%s\n' "$pub" | sed -n '/^-----BEGIN PUBLIC KEY-----$/,/^-----END PUBLIC KEY-----$/p' | sed '1d;$d' | tr -d '\n')
case $body in "" | *[!A-Za-z0-9+/=]*) echo "RELEASE_PUBKEY is not a PEM public key" >&2; exit 1 ;; esac

repo=$(cd "$(dirname "$0")/../.." && pwd)
out=${1:-$repo/dist/release}
mkdir -p "$out"
out=$(cd "$out" && pwd)
[ -z "$(ls -A "$out")" ] || { echo "$out is not empty" >&2; exit 1; }
cd "$repo"

export CGO_ENABLED=0 GOOS=linux GOAMD64=v1 GOARM64=v8.0 GOFLAGS= GOWORK=off
for arch in amd64 arm64; do
	for cmd in warden-agent warden-fw warden-hub warden-signer; do
		if ! ls "cmd/$cmd"/*.go >/dev/null 2>&1; then
			[ "${REQUIRE_ALL:-0}" = 0 ] || { echo "cmd/$cmd is missing" >&2; exit 1; }
			echo "skipping cmd/$cmd: not there" >&2
			continue
		fi
		GOARCH=$arch go build -trimpath -buildvcs=false \
			-ldflags "-s -w -buildid= -X warden/internal/version.Version=$VERSION -X warden/internal/agent/update.releaseKey=$body" \
			-o "$out/$cmd-linux-$arch" "./cmd/$cmd"
	done
done

cp deploy/systemd/*.service deploy/hub/Caddyfile deploy/hub/litestream.yml "$out/"
cp deploy/uninstall-agent.sh "$out/"
for s in install-agent.sh install-hub.sh; do
	sed "s|@RELEASE_PUBKEY_BASE64@|$body|" "deploy/$s" >"$out/$s"
done
(cd "$out" && { command -v sha256sum >/dev/null && sha256sum -- * || shasum -a 256 -- *; }) >"$out.SHA256SUMS"
echo "built $out; checksums in $out.SHA256SUMS"
