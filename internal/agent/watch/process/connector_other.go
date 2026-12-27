//go:build !linux

package process

import (
	"context"
	"errors"
)

// Connector is the kernel's process event connector, which only Linux has.
type Connector struct{}

// Run implements Source.
func (Connector) Run(context.Context, chan<- int) error { return errors.ErrUnsupported }
