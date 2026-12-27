package command

import (
	"crypto/ed25519"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
)

// signatureDomain keeps a command signature from being valid for anything else
// signed with the same key.
const signatureDomain = "warden/command/v1\x00"

// Signer signs commands with one key.
type Signer struct {
	keyID string
	key   ed25519.PrivateKey
}

// NewSigner returns a Signer. The key ID must match the one agents have pinned.
func NewSigner(keyID string, key ed25519.PrivateKey) (*Signer, error) {
	if keyID == "" {
		return nil, errors.New("command: empty key ID")
	}
	if len(key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("command: private key has %d bytes", len(key))
	}
	return &Signer{keyID: keyID, key: key}, nil
}

// KeyID identifies the signing key.
func (s *Signer) KeyID() string { return s.keyID }

// Sign serializes and signs a command.
func (s *Signer) Sign(cmd *wardenv1.Command) (*wardenv1.SignedCommand, error) {
	if Kind(cmd) == "" {
		return nil, errors.New("command: empty body")
	}
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(cmd)
	if err != nil {
		return nil, fmt.Errorf("command: marshal: %w", err)
	}
	return s.SignPayload(payload), nil
}

// SignPayload signs an already serialized command. The signer process uses it
// so that it signs exactly the bytes a person approved.
func (s *Signer) SignPayload(payload []byte) *wardenv1.SignedCommand {
	return &wardenv1.SignedCommand{
		Payload:   payload,
		KeyId:     s.keyID,
		Signature: ed25519.Sign(s.key, signedBytes(payload)),
	}
}

func signedBytes(payload []byte) []byte {
	return append([]byte(signatureDomain), payload...)
}
