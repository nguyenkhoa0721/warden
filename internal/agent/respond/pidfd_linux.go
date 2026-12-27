package respond

import (
	"syscall"

	"golang.org/x/sys/unix"
)

type pidfd int

func pin(pid int) (Handle, error) {
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return nil, err
	}
	return pidfd(fd), nil
}

// Signal sends to the pinned process only, even if its PID has been reused.
func (p pidfd) Signal(sig syscall.Signal) error {
	return unix.PidfdSendSignal(int(p), sig, nil, 0)
}

// Close releases the descriptor.
func (p pidfd) Close() error { return unix.Close(int(p)) }
