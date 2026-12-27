package process

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// Connector reads the kernel's netlink process connector. It needs
// CAP_NET_ADMIN and the initial PID and network namespaces.
type Connector struct{}

const (
	cnIdxProc = 1
	cnValProc = 1
	listen    = 1
	ignore    = 2
	eventExec = 2
)

func control(op uint32) []byte {
	b := make([]byte, unix.SizeofNlMsghdr+20+4)
	e := binary.NativeEndian
	e.PutUint32(b, uint32(len(b)))
	e.PutUint16(b[4:], unix.NLMSG_DONE)
	e.PutUint32(b[16:], cnIdxProc)
	e.PutUint32(b[20:], cnValProc)
	e.PutUint16(b[32:], 4)
	e.PutUint32(b[36:], op)
	return b
}

// Run implements Source.
func (Connector) Run(ctx context.Context, execs chan<- int) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_CONNECTOR)
	if err != nil {
		return fmt.Errorf("open process connector: %w", err)
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 1<<20)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: cnIdxProc}); err != nil {
		unix.Close(fd)
		return fmt.Errorf("bind process connector: %w", err)
	}
	if err := unix.Sendto(fd, control(listen), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		unix.Close(fd)
		return fmt.Errorf("listen to process connector: %w", err)
	}
	f := os.NewFile(uintptr(fd), "proc-connector")
	defer f.Close()
	defer unix.Sendto(fd, control(ignore), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
	stop := context.AfterFunc(ctx, func() { f.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()
	// The kernel acknowledges; silence means the connector is not built in.
	if err := f.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	buf := make([]byte, 8192)
	acknowledged := false
	for ctx.Err() == nil {
		n, err := f.Read(buf)
		pid := 0
		switch {
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, unix.ENOBUFS):
		case err != nil:
			return fmt.Errorf("read process connector: %w", err)
		default:
			if !acknowledged {
				acknowledged = true
				if err := f.SetReadDeadline(time.Time{}); err != nil {
					return err
				}
			}
			// nlmsghdr, cn_msg, then proc_event: what, cpu, timestamp, pid, tgid.
			if n < 60 || binary.NativeEndian.Uint32(buf[36:]) != eventExec {
				continue
			}
			pid = int(binary.NativeEndian.Uint32(buf[56:]))
		}
		select {
		case execs <- pid:
		case <-ctx.Done():
		}
	}
	return nil
}
