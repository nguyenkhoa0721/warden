#!/bin/sh
# Starts the hub or the signer where no installer can prepare the machine:
# makes the keys on first start and, until an owner exists, a setup code. The
# signer also signs the agent release that the hub hands out.
set -eu
umask 077

# A new key next to existing state could never decrypt it, so a lost key must
# stop the start rather than be replaced.
master_key() { # key-directory state-directory state-file
	[ ! -s "$1/master-key" ] || return 0
	if [ -e "$2/$3" ]; then
		echo "warden: $1/master-key is missing but $2 is in use; restore the key" >&2
		exit 1
	fi
	head -c 32 /dev/urandom >"$1/master-key.new"
	mv "$1/master-key.new" "$1/master-key"
}

# publish_release signs the image's agent files into the volume the hub serves
# them from. The key stays with the signer: the hub faces the internet.
publish_release() { # key-directory
	from=/usr/local/lib/warden to=/usr/local/share/warden/release
	if [ ! -s "$1/release/release.key" ]; then
		rm -rf "$1/release.new"
		warden-release keygen "$1/release.new"
		mv "$1/release.new" "$1/release"
	fi
	pub=$(sed '1d;$d' "$1/release/release.pub" | tr -d '\n')
	rm -rf "$to/.new"
	mkdir "$to/.new"
	install -m 0644 "$from"/release/* "$to/.new/"
	sed "s|@RELEASE_PUBKEY_BASE64@|$pub|" "$from/release/install-agent.sh" >"$to/.new/install-agent.sh"
	warden-release sign -key "$1/release/release.key" -version "$(cat "$from/VERSION")" "$to/.new"
	warden-release verify -pub "$1/release/release.pub" "$to/.new"
	chmod 0644 "$to/.new"/*
	# The manifest goes last. Whoever downloads in between sees a hash that does
	# not match, and installs nothing.
	for f in "$to/.new"/[!M]* "$to/.new/MANIFEST.sig" "$to/.new/MANIFEST"; do
		mv -f "$f" "$to/"
	done
	rmdir "$to/.new"
}

case ${1:-} in
signer)
	state=/var/lib/warden-signer
	key=/var/lib/warden-signer-key
	master_key "$key" "$state" state.sealed
	owners=
	if [ -e "$state/state.sealed" ]; then
		owners=$(warden-signer passkeys --credential "$key/master-key" --state "$state")
	fi
	[ -n "$owners" ] || warden-signer init --credential "$key/master-key" --state "$state"
	publish_release "$key"
	exec warden-signer serve --credential "$key/master-key" --state "$state" \
		--rp-id "$WARDEN_RP_ID" --origin "$WARDEN_PUBLIC_URL" \
		--socket-group warden-sock --allow-user 990
	;;
hub)
	master_key /var/lib/warden-hub-key /var/lib/warden-hub core.db
	exec warden-hub serve
	;;
*)
	echo "usage: entrypoint.sh signer|hub" >&2
	exit 1
	;;
esac
