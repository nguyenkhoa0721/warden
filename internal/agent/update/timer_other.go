//go:build !linux

package update

import (
	"context"
	"errors"
	"time"
)

var errNoSystemd = errors.New("updates need systemd")

// SystemdTimer is unavailable off Linux.
type SystemdTimer struct{}

// Arm implements Timer.
func (SystemdTimer) Arm(context.Context, time.Duration, string, ...string) error { return errNoSystemd }

// Disarm implements Timer.
func (SystemdTimer) Disarm(context.Context) error { return errNoSystemd }

// RestartAgent is unavailable off Linux.
func RestartAgent(context.Context) error { return errNoSystemd }
