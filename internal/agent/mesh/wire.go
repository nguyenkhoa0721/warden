package mesh

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/netip"

	"golang.org/x/crypto/curve25519"
)

// Key is a WireGuard public or private key.
type Key [32]byte

// Datagrams of the mesh itself. The first byte is not a WireGuard message type
// (1 to 4), so WireGuard drops them.
const (
	magic = 0xB7

	typeRegister  = 1 // node to relay
	typeChallenge = 2 // relay to node
	typePing      = 3 // node to node, possibly through a relay
	typePong      = 4

	registerLen  = 2 + 32 + 8 + 16 + 32
	challengeLen = 2 + 32 + 16
	probeLen     = 2 + 32 + 32 + 8 + 8 + 32
)

func encodeKey(k Key) string { return base64.StdEncoding.EncodeToString(k[:]) }

const (
	pairLabel  = "warden mesh pair v1"
	relayLabel = "warden mesh relay register v1"
)

// sharedKey derives a MAC key from two WireGuard static keys. The label keeps
// it apart from everything WireGuard derives from the same secret.
func sharedKey(private, public Key, label string) (Key, error) {
	dh, err := curve25519.X25519(private[:], public[:])
	if err != nil {
		return Key{}, fmt.Errorf("derive shared key: %w", err)
	}
	return Key(mac(Key(sha256.Sum256([]byte(label))), dh)), nil
}

func publicKey(private Key) (Key, error) {
	pub, err := curve25519.X25519(private[:], curve25519.Basepoint)
	if err != nil {
		return Key{}, fmt.Errorf("derive public key: %w", err)
	}
	return Key(pub), nil
}

func mac(key Key, parts ...[]byte) [32]byte {
	h := hmac.New(sha256.New, key[:])
	for _, p := range parts {
		h.Write(p)
	}
	return [32]byte(h.Sum(nil))
}

// probe is a ping or pong. A ping may be padded to test the path MTU; the
// padding is not covered by the MAC, the total length is.
type probe struct {
	typ      byte
	src, dst Key
	nonce    uint64
	stamp    int64 // sender's clock, nanoseconds
}

func (p probe) marshal(key Key, size int) []byte {
	b := make([]byte, max(size, probeLen))
	b[0], b[1] = magic, p.typ
	copy(b[2:], p.src[:])
	copy(b[34:], p.dst[:])
	binary.BigEndian.PutUint64(b[66:], p.nonce)
	binary.BigEndian.PutUint64(b[74:], uint64(p.stamp))
	sum := probeMAC(key, b)
	copy(b[82:], sum[:])
	return b
}

func probeMAC(key Key, b []byte) [32]byte {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(b)))
	return mac(key, b[:82], n[:])
}

// parseProbe reads the fields without authenticating them.
func parseProbe(b []byte) (probe, bool) {
	if len(b) < probeLen || b[0] != magic || (b[1] != typePing && b[1] != typePong) {
		return probe{}, false
	}
	return probe{
		typ: b[1], src: Key(b[2:34]), dst: Key(b[34:66]),
		nonce: binary.BigEndian.Uint64(b[66:]), stamp: int64(binary.BigEndian.Uint64(b[74:])),
	}, true
}

func verifyProbe(key Key, b []byte) bool {
	sum := probeMAC(key, b)
	return hmac.Equal(sum[:], b[82:probeLen])
}

func marshalRegister(key, node Key, stamp int64, cookie [16]byte) []byte {
	b := make([]byte, registerLen)
	b[0], b[1] = magic, typeRegister
	copy(b[2:], node[:])
	binary.BigEndian.PutUint64(b[34:], uint64(stamp))
	copy(b[42:], cookie[:])
	sum := mac(key, b[:58])
	copy(b[58:], sum[:])
	return b
}

func marshalChallenge(relay Key, cookie [16]byte) []byte {
	b := make([]byte, challengeLen)
	b[0], b[1] = magic, typeChallenge
	copy(b[2:], relay[:])
	copy(b[34:], cookie[:])
	return b
}

// unmap turns an IPv4-mapped address back into IPv4, so that addresses from
// different sockets compare equal.
func unmap(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}
