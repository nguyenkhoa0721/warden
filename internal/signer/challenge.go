package signer

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"
)

// The domains keep an assertion given for one purpose from passing as another.
const (
	approvalDomain = "warden/approval/v1\x00"
	sshDomain      = "warden/ssh-cert/v1\x00"
	changeDomain   = "warden/registry/v1\x00"
)

// field length-prefixes b so that no two field lists hash alike.
func field(h hash.Hash, b []byte) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(b)))
	h.Write(n[:])
	h.Write(b)
}

func number(h hash.Hash, v int64) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(v))
	h.Write(n[:])
}

// ApprovalChallenge is the WebAuthn challenge that approves exactly these
// command payloads, in this order.
func ApprovalChallenge(payloads [][]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(approvalDomain))
	number(h, int64(len(payloads)))
	for _, p := range payloads {
		field(h, p)
	}
	return [32]byte(h.Sum(nil))
}

// SSHChallenge is the WebAuthn challenge that approves a terminal certificate.
// The assertion field of the request is not part of it.
func SSHChallenge(r SSHRequest) [32]byte {
	h := sha256.New()
	h.Write([]byte(sshDomain))
	field(h, []byte(r.TerminalID))
	field(h, []byte(r.ServerID))
	field(h, []byte(r.Principal))
	field(h, r.PublicKey)
	number(h, r.ExpiresAt.Unix())
	field(h, r.TunnelPayload)
	return [32]byte(h.Sum(nil))
}

// ChangeChallenge is the WebAuthn challenge that approves a registry change.
func ChangeChallenge(c Change) [32]byte {
	h := sha256.New()
	h.Write([]byte(changeDomain))
	field(h, []byte(c.Kind))
	field(h, []byte(c.UserID))
	field(h, []byte(c.Name))
	field(h, []byte(c.Role))
	field(h, c.CredentialID)
	field(h, c.Registration)
	field(h, []byte(c.RegistrationToken))
	number(h, c.ExpiresAt.Unix())
	return [32]byte(h.Sum(nil))
}
