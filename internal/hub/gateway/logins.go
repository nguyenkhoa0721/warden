package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"

	"warden/internal/hub/store"
)

const maxVouched = 2000

// LoginMemory answers whether a login source is known without recording it,
// and records the ones a person vouched for.
type LoginMemory interface {
	Known(ctx context.Context, src store.LoginSource) (bool, error)
	Learn(ctx context.Context, src store.LoginSource) error
}

// settingLogins keeps one list per server in the settings, because the store's
// only lookup also records what it was asked about.
type settingLogins struct {
	store *store.Store
	mu    sync.Mutex
}

func (l *settingLogins) read(ctx context.Context, src store.LoginSource) (key, hash string, list []string, err error) {
	sum := sha256.Sum256([]byte(src.User + "\x00" + src.Kind + "\x00" + src.Value))
	key, hash = "internal.known."+src.ServerID, hex.EncodeToString(sum[:16])
	b, err := l.store.Setting(ctx, key)
	if errors.Is(err, store.ErrNotFound) {
		return key, hash, nil, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &list)
	}
	if err != nil {
		err = fmt.Errorf("read known logins: %w", err)
	}
	return key, hash, list, err
}

// Known implements LoginMemory.
func (l *settingLogins) Known(ctx context.Context, src store.LoginSource) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, hash, list, err := l.read(ctx, src)
	return slices.Contains(list, hash), err
}

// Learn implements LoginMemory.
func (l *settingLogins) Learn(ctx context.Context, src store.LoginSource) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	key, hash, list, err := l.read(ctx, src)
	if err != nil || slices.Contains(list, hash) {
		return err
	}
	list = append(list, hash)
	b, err := json.Marshal(list[max(0, len(list)-maxVouched):])
	if err != nil {
		return fmt.Errorf("encode known logins: %w", err)
	}
	if _, err := l.store.ObserveLogin(ctx, src, true); err != nil {
		return err
	}
	return l.store.SetSetting(ctx, key, b)
}
