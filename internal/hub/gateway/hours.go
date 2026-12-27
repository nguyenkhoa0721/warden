package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"warden/internal/hub/store"
)

const (
	// minLogins is how many logins of a user are needed before an hour can be
	// called unusual.
	minLogins     = 20
	maxHourUsers  = 200
	maxHourWeight = 1000
)

// hours counts, per user of one server, the logins by hour of the day in UTC.
type hours map[string]*[24]int

func (g *Gateway) loginHours(ctx context.Context, serverID, user string) (key, hash string, all hours, err error) {
	sum := sha256.Sum256([]byte(user))
	key, hash, all = "internal.hours."+serverID, hex.EncodeToString(sum[:16]), hours{}
	b, err := g.store.Setting(ctx, key)
	if errors.Is(err, store.ErrNotFound) {
		return key, hash, all, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &all)
	}
	if err != nil {
		err = fmt.Errorf("read login hours: %w", err)
	}
	return key, hash, all, err
}

// usualHour says the user has logged in around this hour before, or that there
// is too little history to tell.
func (g *Gateway) usualHour(ctx context.Context, serverID, user string, at time.Time) bool {
	g.hourMu.Lock()
	defer g.hourMu.Unlock()
	_, hash, all, err := g.loginHours(ctx, serverID, user)
	if err != nil {
		g.log.Error("judge login hour", "server_id", serverID, "error", err)
		return true
	}
	counts := all[hash]
	if counts == nil {
		return true
	}
	total := 0
	for _, n := range counts {
		total += n
	}
	h := at.UTC().Hour()
	return total < minLogins || counts[(h+23)%24]+counts[h]+counts[(h+1)%24] > 0
}

// LearnHour records that a user normally logs in at this time.
func (g *Gateway) LearnHour(ctx context.Context, serverID, user string, at time.Time) error {
	g.hourMu.Lock()
	defer g.hourMu.Unlock()
	key, hash, all, err := g.loginHours(ctx, serverID, user)
	if err != nil {
		return err
	}
	if all[hash] == nil {
		if len(all) >= maxHourUsers {
			return nil
		}
		all[hash] = new([24]int)
	}
	h := at.UTC().Hour()
	all[hash][h] = min(all[hash][h]+1, maxHourWeight)
	b, err := json.Marshal(all)
	if err == nil {
		err = g.store.SetSetting(ctx, key, b)
	}
	if err != nil {
		return fmt.Errorf("store login hours: %w", err)
	}
	return nil
}
