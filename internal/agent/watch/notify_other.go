//go:build !linux

package watch

import (
	"context"
	"errors"
)

// Notifier is unavailable off Linux; watchers fall back to polling.
type Notifier struct{}

// NewNotifier always fails off Linux.
func NewNotifier(*FS) (*Notifier, error) { return nil, errors.ErrUnsupported }

// Add implements the Linux API.
func (*Notifier) Add(string) error { return errors.ErrUnsupported }

// Events implements the Linux API.
func (*Notifier) Events(context.Context) <-chan FileEvent { return nil }

// Close implements the Linux API.
func (*Notifier) Close() error { return nil }

// Fanotify reports whether events carry the process that caused them.
func (*Notifier) Fanotify() bool { return false }

// LowerIOPriority does nothing off Linux.
func LowerIOPriority() func() { return func() {} }
