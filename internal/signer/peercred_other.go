//go:build !linux && !darwin

package signer

import (
	"errors"
	"net"
)

func peerUID(net.Conn) (uint32, error) {
	return 0, errors.New("peer credentials are not supported on this system")
}
