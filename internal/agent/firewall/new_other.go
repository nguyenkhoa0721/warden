//go:build !linux

package firewall

import "errors"

// ErrUnsupported is returned by New on systems without nftables.
var ErrUnsupported = errors.New("the firewall needs Linux")

// New reports that there is no firewall to manage on this system.
func New(Options) (*Manager, error) { return nil, ErrUnsupported }
