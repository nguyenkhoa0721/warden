package signer

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const (
	stateFile    = "state.sealed"
	lockFile     = "lock"
	logFile      = "signed.log"
	stateAAD     = "warden/signer/state/v1"
	maxStateSize = 4 << 20
	// MasterKeySize is the length of the key in the systemd credential file.
	MasterKeySize = 32
)

// state is everything the signer remembers. It is stored as one sealed blob, so
// the keys are encrypted at rest and nobody without the master key can edit the
// registry.
type state struct {
	ApprovalSeed   []byte               `json:"approval_seed"`
	SSHSeed        []byte               `json:"ssh_seed"`
	Passkeys       []Passkey            `json:"passkeys"`
	UsedChallenges map[string]time.Time `json:"used_challenges"` // until when to remember
	SetupHash      []byte               `json:"setup_hash,omitempty"`
	SetupExpires   time.Time            `json:"setup_expires,omitzero"`
	Recovery       []recoveryCode       `json:"recovery,omitempty"`
}

type recoveryCode struct {
	Hash   []byte `json:"hash"`
	UserID string `json:"user_id"`
}

func newAEAD(master []byte) (cipher.AEAD, error) {
	if len(master) != MasterKeySize {
		return nil, fmt.Errorf("signer: master key must be %d bytes", MasterKeySize)
	}
	block, err := aes.NewCipher(master)
	if err != nil {
		return nil, fmt.Errorf("signer: master key: %w", err)
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// lock takes the state directory for this process, so that two writers cannot
// overwrite each other's used challenges.
func lock(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, lockFile), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("signer: open lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("signer: state is in use by another process: %w", err)
	}
	return f, nil
}

func loadState(dir string, aead cipher.AEAD) (*state, error) {
	f, err := os.Open(filepath.Join(dir, stateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotInitialized
	}
	if err != nil {
		return nil, fmt.Errorf("signer: open state: %w", err)
	}
	defer f.Close()
	sealed, err := io.ReadAll(io.LimitReader(f, maxStateSize+1))
	if err != nil {
		return nil, fmt.Errorf("signer: read state: %w", err)
	}
	if len(sealed) > maxStateSize {
		return nil, errors.New("signer: state file is too large")
	}
	plain, err := aead.Open(nil, nil, sealed, []byte(stateAAD))
	if err != nil {
		return nil, errors.New("signer: state cannot be decrypted: wrong master key or damaged file")
	}
	st := new(state)
	if err := json.Unmarshal(plain, st); err != nil {
		return nil, errors.New("signer: state is malformed")
	}
	if len(st.ApprovalSeed) != ed25519.SeedSize || len(st.SSHSeed) != ed25519.SeedSize {
		return nil, errors.New("signer: state has no keys")
	}
	if st.UsedChallenges == nil {
		st.UsedChallenges = map[string]time.Time{}
	}
	return st, nil
}

// saveState replaces the state durably: temporary file, sync, rename, sync.
func saveState(dir string, aead cipher.AEAD, st *state) error {
	plain, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("signer: encode state: %w", err)
	}
	sealed := aead.Seal(nil, nil, plain, []byte(stateAAD))
	if len(sealed) > maxStateSize {
		return errors.New("signer: state is full")
	}
	tmp, err := os.CreateTemp(dir, ".state-*") // mode 0600
	if err != nil {
		return fmt.Errorf("signer: create state: %w", err)
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(sealed)
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return fmt.Errorf("signer: write state: %w", err)
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, stateFile)); err != nil {
		return fmt.Errorf("signer: replace state: %w", err)
	}
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("signer: open state directory: %w", err)
	}
	if err := errors.Join(d.Sync(), d.Close()); err != nil {
		return fmt.Errorf("signer: sync state directory: %w", err)
	}
	return nil
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b) // never fails
	return b
}
