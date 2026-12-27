package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
)

// ErrDecrypt means a stored value is damaged, was moved from another row or
// column, or was sealed with a key this Cipher does not hold.
var ErrDecrypt = errors.New("store: cannot decrypt value")

const keySize = 32

// Cipher encrypts individual database fields with AES-256-GCM. Each value
// records the ID of its key so that keys can be rotated.
type Cipher struct {
	primary string
	keys    map[string]cipher.AEAD
}

// NewCipher builds a cipher that seals with the given 32-byte key.
func NewCipher(keyID string, key []byte) (*Cipher, error) {
	c := &Cipher{primary: keyID, keys: map[string]cipher.AEAD{}}
	if err := c.AddKey(keyID, key); err != nil {
		return nil, err
	}
	return c, nil
}

// AddKey adds a key that can open old values but never seals. It must be
// called before the Cipher is shared between goroutines.
func (c *Cipher) AddKey(keyID string, key []byte) error {
	if keyID == "" || len(keyID) > 255 || len(key) != keySize {
		return fmt.Errorf("cipher key needs an ID and %d bytes: %w", keySize, ErrInvalid)
	}
	if _, dup := c.keys[keyID]; dup {
		return fmt.Errorf("cipher key %q: %w", keyID, ErrConflict)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("cipher key %q: %w", keyID, err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("cipher key %q: %w", keyID, err)
	}
	c.keys[keyID] = aead
	return nil
}

// associated binds a ciphertext to its place. Lengths are prefixed so that no
// two combinations of names encode alike.
func associated(parts ...string) []byte {
	var b []byte
	for _, p := range parts {
		b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
		b = append(b, p...)
	}
	return b
}

// Seal encrypts plaintext for one column of one row. The layout is the key ID
// length, the key ID, the nonce and the GCM output.
func (c *Cipher) Seal(table, column, rowID string, plaintext []byte) ([]byte, error) {
	aead := c.keys[c.primary]
	out := append([]byte{byte(len(c.primary))}, c.primary...)
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("seal: %w", err)
	}
	out = append(out, nonce...)
	return aead.Seal(out, nonce, plaintext, associated(table, column, rowID, c.primary)), nil
}

// Open decrypts a value sealed for the same table, column and row.
func (c *Cipher) Open(table, column, rowID string, sealed []byte) ([]byte, error) {
	if len(sealed) < 1 || len(sealed) < 1+int(sealed[0]) {
		return nil, ErrDecrypt
	}
	id, rest := string(sealed[1:1+int(sealed[0])]), sealed[1+int(sealed[0]):]
	aead, ok := c.keys[id]
	if !ok || len(rest) < aead.NonceSize() {
		return nil, ErrDecrypt
	}
	out, err := aead.Open(nil, rest[:aead.NonceSize()], rest[aead.NonceSize():], associated(table, column, rowID, id))
	if err != nil {
		return nil, ErrDecrypt
	}
	return out, nil
}
