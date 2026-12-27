package mesh

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/protobuf/proto"
)

const (
	keyFile   = "wg.key"
	meshFile  = "mesh.pb"
	relayFile = "relay.pb"
)

// writeFile replaces dir/name so that a crash leaves the old or the new.
func writeFile(dir, name string, data []byte) (err error) {
	f, err := os.CreateTemp(dir, name+".tmp*") // mode 0600
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// loadKey reads the machine's WireGuard private key, making one the first
// time. A damaged key file is an error: a new key would silently cut this
// server off from its peers.
func loadKey(dir string) (Key, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Key{}, fmt.Errorf("create mesh state directory: %w", err)
	}
	path := filepath.Join(dir, keyFile)
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		k, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return Key{}, fmt.Errorf("generate wireguard key: %w", err)
		}
		if err := writeFile(dir, keyFile, []byte(k.String()+"\n")); err != nil {
			return Key{}, fmt.Errorf("store wireguard key: %w", err)
		}
		return Key(k), nil
	}
	if err != nil {
		return Key{}, fmt.Errorf("read wireguard key: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return Key{}, fmt.Errorf("protect wireguard key: %w", err)
	}
	k, err := wgtypes.ParseKey(strings.TrimSpace(string(b)))
	if err != nil {
		return Key{}, errors.New("read wireguard key: file is damaged")
	}
	return Key(k), nil
}

func saveMessage(dir, name string, m proto.Message) error {
	b, err := proto.Marshal(m)
	if err != nil {
		return fmt.Errorf("encode %s: %w", name, err)
	}
	if err := writeFile(dir, name, b); err != nil {
		return fmt.Errorf("store %s: %w", name, err)
	}
	return nil
}

// loadMessage reports false when nothing was stored.
func loadMessage(dir, name string, m proto.Message) (bool, error) {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err == nil {
		err = proto.Unmarshal(b, m)
	}
	if err != nil {
		return false, fmt.Errorf("load %s: %w", name, err)
	}
	return true, nil
}
