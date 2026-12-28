//go:build !linux

package remediate

import (
	"context"
	"errors"
)

var errNoSystemd = errors.New("systemd unavailable")

type noSystemd struct{}

// NewSystemd returns a Systemd that refuses everything: there is none here.
func NewSystemd() Systemd { return noSystemd{} }

func (noSystemd) Stop(context.Context, string) error       { return errNoSystemd }
func (noSystemd) Disable(context.Context, string) error    { return errNoSystemd }
func (noSystemd) Reload(context.Context) error             { return errNoSystemd }
func (noSystemd) Start(context.Context, string, Job) error { return errNoSystemd }
func (noSystemd) State(context.Context, string) (UnitState, error) {
	return UnitState{}, errNoSystemd
}
func (noSystemd) ResetFailed(context.Context, string) error { return errNoSystemd }
