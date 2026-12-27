package ops

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"warden/internal/hub/store"
)

const settingRevision = "internal.firewall_revision"

// nextRevision numbers a ruleset to be applied. Agents refuse a revision they
// have confirmed with other content, so no two may be alike, however close
// together they are prepared and whatever the clock does. It is the time in
// milliseconds, or one more than the last where that is not later.
func (s *Service) nextRevision(ctx context.Context) (uint64, error) {
	s.revMu.Lock()
	defer s.revMu.Unlock()
	var last uint64
	b, err := s.store.Setting(ctx, settingRevision)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		return 0, fmt.Errorf("read firewall revision: %w", err)
	default:
		if last, err = strconv.ParseUint(string(b), 10, 63); err != nil {
			return 0, fmt.Errorf("read firewall revision: %w", err)
		}
	}
	next := max(uint64(s.now().UnixMilli()), last+1)
	if err := s.store.SetSetting(ctx, settingRevision, strconv.AppendUint(nil, next, 10)); err != nil {
		return 0, fmt.Errorf("store firewall revision: %w", err)
	}
	return next, nil
}
