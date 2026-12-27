//go:build !linux

package appsec

import (
	"context"
	"errors"
)

var errNoSystemd = errors.New("AppSec needs systemd")

type systemdUnits struct{}

func (systemdUnits) Reload(context.Context, string) error         { return errNoSystemd }
func (systemdUnits) Active(context.Context, string) (bool, error) { return false, errNoSystemd }
