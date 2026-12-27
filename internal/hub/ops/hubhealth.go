package ops

import (
	"context"
	"errors"
	"fmt"

	"warden/internal/hub/store"
)

// SettingForeignReplica exists while another hub is known to write to this
// hub's replica path. The primary keeps it, so a restart forgets nothing.
const SettingForeignReplica = "internal.replication_foreign"

// DiskSpace is the room left where the hub keeps its state, in bytes.
type DiskSpace struct {
	Free, Total uint64
	Unsent      uint64 // Litestream's local copy of what is not uploaded yet
}

// DiskLevel grades the free space: "" when there is enough, "warning" below 15%
// or 5 GiB and "danger" below 5% or 1 GiB, whichever is smaller.
func DiskLevel(d DiskSpace) string {
	const gib = 1 << 30
	switch {
	case d.Total == 0:
		return ""
	case d.Free < min(d.Total/20, gib):
		return "danger"
	case d.Free < min(d.Total/100*15, 5*gib):
		return "warning"
	}
	return ""
}

// Describe says what is left and how much of the disk waits for upload.
func (d DiskSpace) Describe() string {
	const mib = 1 << 20
	return fmt.Sprintf("%d MiB free of %d MiB; the Litestream directory waiting to be sent (.core.db-litestream) uses %d MiB.",
		d.Free/mib, d.Total/mib, d.Unsent/mib)
}

// hubReadiness reports what threatens the hub's own data.
func (s *Service) hubReadiness(ctx context.Context, add func(id, level, title, detail, fix string)) error {
	_, err := s.store.Setting(ctx, SettingForeignReplica)
	switch {
	case err == nil:
		add("replica-foreign", "danger", "Another hub is writing to the same replica path",
			"The backup has mixed data from two hubs and cannot be trusted.",
			"Stop one of them, give each hub its own path, then create a new replica.")
	case !errors.Is(err, store.ErrNotFound):
		return fmt.Errorf("read replica state: %w", err)
	}
	if s.cfg.Disk == nil {
		return nil
	}
	space, err := s.cfg.Disk()
	if err != nil {
		s.log.Warn("read free space", "error", err)
		return nil
	}
	if level := DiskLevel(space); level != "" {
		add("hub-disk", level, "The hub disk is nearly full", space.Describe(),
			"Free up space; if S3 is offline, restore the connection.")
	}
	return nil
}
