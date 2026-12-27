package respond

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/collect"
	"warden/internal/agent/dockerapi"
	"warden/internal/core"
)

const (
	// MaxAutomaticFreeze is how long a freeze that no person approved lasts.
	MaxAutomaticFreeze = 24 * time.Hour
	// MaxActiveAutomatic is how many such freezes may be in force at once.
	MaxActiveAutomatic = 5

	expiryInterval = time.Minute
)

// ErrTooManyFrozen means MaxActiveAutomatic freezes are already in force.
var ErrTooManyFrozen = errors.New("too many automatic freezes in force")

// FreezeState is what History keeps.
type FreezeState struct {
	Recent []time.Time     `json:"recent,omitempty"`    // for the hourly limit
	Active []FrozenByAgent `json:"automatic,omitempty"` // freezes that will expire
}

// FrozenByAgent is an automatic freeze in force. Exactly one of ContainerID,
// Cgroup and PID says what to resume.
type FrozenByAgent struct {
	Method      Method    `json:"method"`
	ContainerID string    `json:"container_id,omitempty"`
	Cgroup      string    `json:"cgroup,omitempty"`
	PID         uint32    `json:"pid,omitempty"`
	StartTicks  uint64    `json:"start_ticks,omitempty"`
	BootID      string    `json:"boot_id,omitempty"`
	ExpiresAt   time.Time `json:"expires_at"`
	// Resumed marks one that has expired and only awaits being reported.
	Resumed bool `json:"resumed,omitempty"`
}

func (f FrozenByAgent) key() string {
	switch {
	case f.ContainerID != "":
		return "container " + f.ContainerID
	case f.Cgroup != "":
		return "cgroup " + f.Cgroup
	}
	return "process " + strconv.FormatUint(uint64(f.PID), 10) + " " + strconv.FormatUint(f.StartTicks, 10)
}

func (r *Responder) load() (FreezeState, error) {
	if r.opt.History == nil {
		return FreezeState{}, errors.New("no freeze history")
	}
	s, err := r.opt.History.Load()
	if err != nil {
		return s, fmt.Errorf("load freeze history: %w", err)
	}
	return s, nil
}

func (r *Responder) save(s FreezeState) error {
	if err := r.opt.History.Save(s); err != nil {
		return fmt.Errorf("save freeze history: %w", err)
	}
	return nil
}

// reserve records a freeze before it happens, so that a crash in between
// cannot leave a freeze that never ends or forget what it cost. Anything but
// an approved command counts as automatic.
func (r *Responder) reserve(ctx context.Context, class wardenv1.CommandClass, f FrozenByAgent) error {
	s, err := r.load()
	if err != nil {
		return err
	}
	now := r.opt.Now()
	// Entries far in the future are left over from a wrong clock.
	s.Recent = slices.DeleteFunc(s.Recent, func(t time.Time) bool {
		return !t.After(now.Add(-time.Hour)) || t.After(now.Add(time.Hour))
	})
	if len(s.Recent) >= FreezesPerHour {
		return ErrRateLimited
	}
	s.Recent = append(s.Recent, now)
	s.Active = slices.DeleteFunc(s.Active, func(a FrozenByAgent) bool {
		return !a.Resumed && (a.key() == f.key() || r.over(ctx, a))
	})
	if class != wardenv1.CommandClass_COMMAND_CLASS_APPROVED {
		active := 0
		for _, a := range s.Active {
			if !a.Resumed {
				active++
			}
		}
		if active >= MaxActiveAutomatic {
			return ErrTooManyFrozen
		}
		f.BootID = r.bootID()
		f.ExpiresAt = now.Add(MaxAutomaticFreeze)
		s.Active = append(s.Active, f)
	}
	return r.save(s)
}

// forget drops the records of freezes that are no longer the agent's to end:
// resumed, or taken over by a person.
func (r *Responder) forget(keys ...string) error {
	s, err := r.load()
	if err != nil {
		return err
	}
	n := len(s.Active)
	s.Active = slices.DeleteFunc(s.Active, func(a FrozenByAgent) bool { return !a.Resumed && slices.Contains(keys, a.key()) })
	if len(s.Active) == n {
		return nil
	}
	return r.save(s)
}

// already is the answer for what is frozen as it stands. An approval of it
// means it must no longer expire.
func (r *Responder) already(class wardenv1.CommandClass, f FrozenByAgent) (Method, error) {
	if class == wardenv1.CommandClass_COMMAND_CLASS_APPROVED {
		if err := r.forget(f.key()); err != nil {
			return "", err
		}
	}
	return f.Method, nil
}

func (r *Responder) bootID() string {
	data, err := collect.ReadBounded(r.path("proc/sys/kernel/random/boot_id"), 64)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// over reports that a recorded freeze is certainly no longer in force. When
// that cannot be told, it is taken to be.
func (r *Responder) over(ctx context.Context, f FrozenByAgent) bool {
	if f.ContainerID != "" {
		if r.opt.Containers == nil {
			return false
		}
		c, err := r.opt.Containers.Inspect(ctx, f.ContainerID)
		return errors.Is(err, dockerapi.ErrNotFound) || err == nil && c.State != "paused"
	}
	// A reboot ends every freeze of a process.
	if boot := r.bootID(); boot != "" && f.BootID != "" && boot != f.BootID {
		return true
	}
	if f.Cgroup != "" {
		data, err := collect.ReadBounded(r.cgroupPath(f.Cgroup, "cgroup.freeze"), 8)
		return errors.Is(err, fs.ErrNotExist) || err == nil && strings.TrimSpace(string(data)) != "1"
	}
	// A stop signal takes a moment to show, so only the end of the process
	// counts.
	st, err := collect.ReadStat(r.opt.Root, int(f.PID))
	return errors.Is(err, fs.ErrNotExist) || err == nil && st.StartTicks != f.StartTicks
}

func (r *Responder) resume(ctx context.Context, f FrozenByAgent) error {
	switch {
	case f.ContainerID != "":
		if r.opt.Containers == nil {
			return dockerapi.ErrUnavailable
		}
		return r.opt.Containers.Unpause(ctx, f.ContainerID)
	case f.Cgroup != "":
		return r.writeFreeze(f.Cgroup, "0")
	}
	h, _, err := r.identify(&wardenv1.ProcessRef{Pid: f.PID, StartTimeTicks: f.StartTicks})
	if errors.Is(err, ErrStale) {
		return nil
	}
	if err != nil {
		return err
	}
	defer h.Close()
	return h.Signal(syscall.SIGCONT)
}

// Run ends automatic freezes when their time is up, starting at once with
// those that ran out while the agent was not running.
func (r *Responder) Run(ctx context.Context) {
	tick := time.NewTicker(expiryInterval)
	defer tick.Stop()
	for {
		if err := r.Expire(ctx); err != nil && ctx.Err() == nil {
			r.opt.Log.Warn("expire freezes", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// Expire resumes what has been frozen automatically for MaxAutomaticFreeze and
// reports each. What fails is kept and tried again next time.
func (r *Responder) Expire(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, err := r.load()
	if err != nil {
		return err
	}
	now := r.opt.Now()
	var errs []error
	changed := false
	kept := s.Active[:0]
	for _, f := range s.Active {
		// A clock set back must not stretch a freeze.
		if limit := now.Add(MaxAutomaticFreeze); f.ExpiresAt.After(limit) {
			f.ExpiresAt, changed = limit, true
		}
		if !f.Resumed {
			switch {
			case r.over(ctx, f):
				changed = true
				continue
			case now.Before(f.ExpiresAt):
				kept = append(kept, f)
				continue
			}
			if err := r.resume(ctx, f); err != nil {
				errs = append(errs, fmt.Errorf("resume %s: %w", f.key(), err))
				kept = append(kept, f)
				continue
			}
			f.Resumed, changed = true, true
		}
		if err := r.report(f, now); err != nil {
			errs = append(errs, fmt.Errorf("report expiry: %w", err))
			kept = append(kept, f)
			continue
		}
		changed = true
	}
	s.Active = kept
	if changed {
		errs = append(errs, r.save(s))
	}
	return errors.Join(errs...)
}

func (r *Responder) report(f FrozenByAgent, now time.Time) error {
	id, err := uuid.NewV7()
	if err != nil {
		return err
	}
	attributes := map[string]string{
		"action": "freeze_expired",
		"method": string(f.Method),
	}
	subject := f.Cgroup
	switch {
	case f.ContainerID != "":
		subject = f.ContainerID
		attributes[core.AttrContainerID] = f.ContainerID
	case f.PID != 0:
		subject = "pid " + strconv.FormatUint(uint64(f.PID), 10)
		attributes[core.AttrPID] = strconv.FormatUint(uint64(f.PID), 10)
		attributes[core.AttrStartTicks] = strconv.FormatUint(f.StartTicks, 10)
	}
	if r.opt.Emit == nil {
		r.opt.Log.Warn("automatic freeze expired", "subject", subject)
		return nil
	}
	return r.opt.Emit(&wardenv1.Event{
		Id: id.String(), At: timestamppb.New(now), Kind: core.EventNote,
		Severity: wardenv1.Severity_SEVERITY_HIGH, Subject: subject, Attributes: attributes,
	})
}

// genuine reports whether the running file is the daemon installed at the path
// its link shows. The link alone proves nothing: in a mount namespace of its
// own, any program can be made to appear at any path.
func genuine(link string, running, installed fs.FileInfo) bool {
	st, ok := running.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || running.Mode().Perm()&0o022 != 0 {
		return false
	}
	// Replaced by an upgrade while running: nothing links to it any more.
	if strings.HasSuffix(link, deletedSuffix) && st.Nlink == 0 {
		return true
	}
	return installed != nil && os.SameFile(running, installed)
}

const deletedSuffix = " (deleted)"

func (r *Responder) genuineExecutable(pid int, link string) (bool, error) {
	running, err := os.Stat(r.proc(pid, "exe"))
	if err != nil {
		return false, err
	}
	installed, err := os.Stat(r.path(strings.TrimPrefix(strings.TrimSuffix(link, deletedSuffix), "/")))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	return genuine(link, running, installed), nil
}
