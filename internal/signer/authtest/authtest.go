// Package authtest is a software passkey, so that tests can run whole WebAuthn
// ceremonies.
package authtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"slices"
)

// Flags of authenticator data.
const (
	FlagUserPresent  byte = 0x01
	FlagUserVerified byte = 0x04
	flagAttested     byte = 0x40
)

// Authenticator is one passkey. Change the fields to make it misbehave.
type Authenticator struct {
	RPID    string
	Origin  string
	Flags   byte
	Counter uint32 // sent as is
	ID      []byte
	// UserHandle is returned by assertions, as a discoverable credential does.
	UserHandle []byte

	key *ecdsa.PrivateKey
}

// New returns a passkey that verifies its user.
func New(rpID, origin string) *Authenticator {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	id := make([]byte, 32)
	rand.Read(id)
	return &Authenticator{RPID: rpID, Origin: origin, Flags: FlagUserPresent | FlagUserVerified, ID: id, key: key}
}

// PublicKey returns the COSE encoding of the public key.
func (a *Authenticator) PublicKey() []byte {
	point, err := a.key.PublicKey.Bytes() // 0x04, x, y
	if err != nil {
		panic(err)
	}
	// CBOR map {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}.
	out := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}
	out = append(out, point[1:33]...)
	out = append(out, 0x22, 0x58, 0x20)
	return append(out, point[33:]...)
}

func (a *Authenticator) authData(flags byte) []byte {
	hash := sha256.Sum256([]byte(a.RPID))
	out := append(hash[:], flags)
	return binary.BigEndian.AppendUint32(out, a.Counter)
}

func (a *Authenticator) clientData(kind string, challenge []byte) []byte {
	b, _ := json.Marshal(map[string]any{
		"type": kind, "challenge": base64.RawURLEncoding.EncodeToString(challenge), "origin": a.Origin,
	})
	return b
}

var b64 = base64.RawURLEncoding.EncodeToString

func (a *Authenticator) response(body map[string]any) []byte {
	b, _ := json.Marshal(map[string]any{"id": b64(a.ID), "rawId": b64(a.ID), "type": "public-key", "response": body})
	return b
}

// Register answers navigator.credentials.create with "none" attestation.
func (a *Authenticator) Register(challenge []byte) []byte {
	data := a.authData(a.Flags | flagAttested)
	data = append(data, make([]byte, 16)...) // AAGUID
	data = binary.BigEndian.AppendUint16(data, uint16(len(a.ID)))
	data = append(data, a.ID...)
	data = append(data, a.PublicKey()...)

	// CBOR {"fmt": "none", "attStmt": {}, "authData": bytes}.
	obj := []byte{0xa3, 0x63}
	obj = append(obj, "fmt"...)
	obj = append(obj, 0x64)
	obj = append(obj, "none"...)
	obj = append(obj, 0x67)
	obj = append(obj, "attStmt"...)
	obj = append(obj, 0xa0, 0x68)
	obj = append(obj, "authData"...)
	obj = append(obj, 0x59)
	obj = binary.BigEndian.AppendUint16(obj, uint16(len(data)))
	obj = append(obj, data...)
	return a.response(map[string]any{
		"clientDataJSON":    b64(a.clientData("webauthn.create", challenge)),
		"attestationObject": b64(obj),
	})
}

// Assert answers navigator.credentials.get, advancing a non-zero counter.
func (a *Authenticator) Assert(challenge []byte) []byte {
	if a.Counter != 0 {
		a.Counter++
	}
	data := a.authData(a.Flags)
	client := a.clientData("webauthn.get", challenge)
	clientHash := sha256.Sum256(client)
	digest := sha256.Sum256(slices.Concat(data, clientHash[:]))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		panic(err)
	}
	body := map[string]any{"clientDataJSON": b64(client), "authenticatorData": b64(data), "signature": b64(sig)}
	if len(a.UserHandle) > 0 {
		body["userHandle"] = b64(a.UserHandle)
	}
	return a.response(body)
}
