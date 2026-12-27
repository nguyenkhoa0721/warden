package app

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"syscall"
	"time"

	"warden/internal/hub/alert"
	"warden/internal/hub/ops"
	"warden/internal/hub/store"
)

const (
	replicationEvery = 30 * time.Second
	diskEvery        = time.Minute
	// soleChecks is how many checks in a row must find no other writer before
	// the warning goes. One proves little: only the writer that is behind can
	// see the other.
	soleChecks = 10
	// litestreamDir is where Litestream keeps what it has not uploaded, next
	// to core.db. It grows for as long as the store is unreachable.
	litestreamDir = ".core.db-litestream"
	maxWalked     = 100_000
)

// diverged is what tells a second writer apart; *ha.Litestream implements it.
type diverged interface {
	Diverged(ctx context.Context) (bool, error)
}

// replicaHealth remembers, between checks, what has been said about the
// replica. It belongs to one goroutine.
type replicaHealth struct{ sole int }

// checkReplication looks at the replica once and raises or clears the warning
// about a second writer.
func (in *integrations) checkReplication(ctx context.Context, h *replicaHealth) {
	n := in.n
	status := in.lag.Check(ctx)
	_, err := n.store.Setting(ctx, ops.SettingForeignReplica)
	flagged := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		n.app.log.Warn("read replica state", "error", err)
		return
	}
	switch {
	case status.Foreign:
		h.sole = 0
		if flagged {
			return
		}
		if err := n.store.SetSetting(ctx, ops.SettingForeignReplica, []byte("true")); err != nil {
			n.app.log.Warn("record a second replica writer", "error", err)
		}
		n.alert(criticalAlert("replication_foreign", "Another hub is writing to the same replica path",
			"The backup can no longer be trusted. Stop one of the two hubs, give each hub its own path, then create a new replica."))
	case flagged:
		// The monitor also says "not foreign" when it could not look.
		d, ok := n.app.cfg.Replica.(diverged)
		if !ok {
			return
		}
		ahead, err := d.Diverged(ctx)
		if err != nil || ahead {
			h.sole = 0
			return
		}
		if h.sole++; h.sole < soleChecks {
			return
		}
		h.sole = 0
		if err := n.store.DeleteSetting(ctx, ops.SettingForeignReplica); err != nil {
			n.app.log.Warn("clear the second replica writer", "error", err)
		}
	}
}

func (in *integrations) watchReplication(ctx context.Context) {
	h := new(replicaHealth)
	every(ctx, replicationEvery, func() { in.checkReplication(ctx, h) })
}

// diskSpace reads the room left in the state directory and what Litestream
// holds there.
func (in *integrations) diskSpace() (ops.DiskSpace, error) {
	cfg := &in.n.app.cfg
	if cfg.Disk != nil {
		return cfg.Disk(cfg.StateDir)
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(cfg.StateDir, &st); err != nil {
		return ops.DiskSpace{}, err
	}
	size := uint64(st.Bsize)
	return ops.DiskSpace{Free: uint64(st.Bavail) * size, Total: uint64(st.Blocks) * size,
		Unsent: dirSize(filepath.Join(cfg.StateDir, litestreamDir))}, nil
}

// dirSize adds up the files under dir, as far as they can be read.
func dirSize(dir string) uint64 {
	var total uint64
	walked := 0
	// A file that vanishes while being looked at is not worth reporting.
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if walked++; walked > maxWalked {
			return fs.SkipAll
		}
		if err != nil || d.IsDir() {
			return nil
		}
		if info, err := d.Info(); err == nil && info.Mode().IsRegular() {
			total += uint64(info.Size())
		}
		return nil
	})
	return total
}

// checkDisk alerts when the free space gets worse than last, which it returns
// anew.
func (in *integrations) checkDisk(last string) string {
	space, err := in.diskSpace()
	if err != nil {
		in.n.app.log.Warn("read free space", "error", err)
		return last
	}
	level := ops.DiskLevel(space)
	if level == last || level == "" || last == "danger" {
		return level
	}
	// Separate keys: the second must not be taken for a repeat of the first.
	v := alert.Alert{Severity: alert.Warning, Key: "hub_disk", Path: "/readiness",
		Title: "The hub disk is nearly full", Body: space.Describe()}
	if level == "danger" {
		v.Severity, v.Key, v.Title = alert.Critical, "hub_disk_full", "The hub disk is almost full"
	}
	in.n.alert(v)
	return level
}

func (in *integrations) watchDisk(ctx context.Context) {
	level := in.checkDisk("")
	every(ctx, diskEvery, func() { level = in.checkDisk(level) })
}
