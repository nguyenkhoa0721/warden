#!/bin/sh
# Starts the hub or the signer where no installer can prepare the machine:
# makes the master key on first start and, until an owner exists, a setup code.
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
