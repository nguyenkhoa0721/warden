// Package signer is the authority behind every command that needs a person.
//
// It runs as its own process and user (cmd/warden-signer), holds the approval
// key and the SSH CA, and keeps its own list of passkeys and roles. It trusts
// nothing the hub says except as far as a passkey assertion, checked here,
// covers the exact bytes.
package signer
