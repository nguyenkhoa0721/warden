package firewall

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// The connection table of a busy server is large, and the libraries read a
// whole dump into memory. These few functions handle one datagram at a time.

const (
	ctMsgGet    = unix.NFNL_SUBSYS_CTNETLINK<<8 | 1
	ctMsgDelete = unix.NFNL_SUBSYS_CTNETLINK<<8 | 2

	ctaTupleOrig = 1
	ctaStatus    = 3
	ctaZone      = 18

	ctaTupleIP    = 1
	ctaTupleProto = 2

	ctaIPv4Src, ctaIPv4Dst, ctaIPv6Src, ctaIPv6Dst = 1, 2, 3, 4
	ctaProtoNum, ctaProtoDstPort                   = 1, 3

	ctStatusSeenReply = 1 << 1

	// maxDeletes bounds what one pass remembers for deletion.
	maxDeletes = 32768
)

type rawConnection struct {
	connection
	family      uint8
	tuple, zone []byte
}

// attributes calls fn for each netlink attribute in b.
func attributes(b []byte, fn func(kind uint16, value []byte)) {
	for len(b) >= 4 {
		n := int(binary.NativeEndian.Uint16(b))
		if n < 4 || n > len(b) {
			return
		}
		fn(binary.NativeEndian.Uint16(b[2:])&0x3fff, b[4:n])
		b = b[min((n+3)&^3, len(b)):]
	}
}

func parseConnection(body []byte) (rawConnection, bool) {
	var c rawConnection
	if len(body) < 4 {
		return c, false
	}
	c.family = body[0]
	attributes(body[4:], func(kind uint16, v []byte) {
		switch kind {
		case ctaTupleOrig:
			c.tuple = v
		case ctaZone:
			c.zone = v
		case ctaStatus:
			if len(v) == 4 {
				c.Replied = binary.BigEndian.Uint32(v)&ctStatusSeenReply != 0
			}
		}
	})
	attributes(c.tuple, func(kind uint16, v []byte) {
		attributes(v, func(inner uint16, v []byte) {
			switch {
			case kind == ctaTupleIP && (inner == ctaIPv4Src || inner == ctaIPv6Src):
				c.Source, _ = netip.AddrFromSlice(v)
			case kind == ctaTupleIP && (inner == ctaIPv4Dst || inner == ctaIPv6Dst):
				c.Destination, _ = netip.AddrFromSlice(v)
			case kind == ctaTupleProto && inner == ctaProtoNum && len(v) >= 1:
				c.Proto = v[0]
			case kind == ctaTupleProto && inner == ctaProtoDstPort && len(v) == 2:
				c.Port = binary.BigEndian.Uint16(v)
			}
		})
	})
	return c, c.Source.IsValid() && c.Destination.IsValid()
}

func openConntrack() (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return -1, fmt.Errorf("open conntrack socket: %w", err)
	}
	// A lost reply must not hang the caller, who holds the state lock.
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 5}); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func ctSend(fd int, kind, flags uint16, family uint8, attrs []byte) error {
	b := make([]byte, unix.NLMSG_HDRLEN+4, unix.NLMSG_HDRLEN+4+len(attrs))
	b = append(b, attrs...)
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], kind)
	binary.NativeEndian.PutUint16(b[6:], flags)
	b[unix.NLMSG_HDRLEN] = family
	return unix.Sendto(fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
}

// ctReceive reads replies until the kernel ends the exchange.
func ctReceive(ctx context.Context, fd int, fn func(body []byte)) error {
	buf := make([]byte, 1<<17)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read conntrack: %w", err)
		}
		messages, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return fmt.Errorf("parse conntrack: %w", err)
		}
		for _, m := range messages {
			switch m.Header.Type {
			case unix.NLMSG_DONE:
				return nil
			case unix.NLMSG_ERROR:
				if len(m.Data) < 4 {
					return errors.New("short netlink error")
				}
				if code := int32(binary.NativeEndian.Uint32(m.Data)); code != 0 {
					return syscall.Errno(-code)
				}
				return nil
			default:
				fn(m.Data)
			}
		}
	}
}

func dumpConnections(ctx context.Context, fn func(rawConnection)) error {
	fd, err := openConntrack()
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := ctSend(fd, ctMsgGet, unix.NLM_F_REQUEST|unix.NLM_F_DUMP, unix.AF_UNSPEC, nil); err != nil {
		return fmt.Errorf("dump conntrack: %w", err)
	}
	return ctReceive(ctx, fd, func(body []byte) {
		if c, ok := parseConnection(body); ok {
			fn(c)
		}
	})
}

func (linuxKernel) conntrackUsage() (count, limit uint64, ok bool) {
	// These files hold the values of the network namespace of the reader.
	read := func(name string) (uint64, bool) {
		b, err := os.ReadFile("/proc/sys/net/netfilter/" + name)
		if err != nil {
			return 0, false
		}
		n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		return n, err == nil
	}
	count, haveCount := read("nf_conntrack_count")
	limit, haveLimit := read("nf_conntrack_max")
	return count, limit, haveCount && haveLimit && limit > 0
}

func (linuxKernel) connections(ctx context.Context, fn func(connection)) error {
	return dumpConnections(ctx, func(c rawConnection) { fn(c.connection) })
}

func attribute(kind uint16, value []byte) []byte {
	b := make([]byte, (4+len(value)+3)&^3)
	binary.NativeEndian.PutUint16(b, uint16(4+len(value)))
	binary.NativeEndian.PutUint16(b[2:], kind)
	copy(b[4:], value)
	return b
}

func (linuxKernel) deleteConnections(ctx context.Context, match func(connection) bool) error {
	fd, err := openConntrack()
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	for {
		var doomed [][]byte
		var families []uint8
		more := false
		err := dumpConnections(ctx, func(c rawConnection) {
			if !match(c.connection) {
				return
			}
			if len(doomed) == maxDeletes {
				more = true
				return
			}
			attrs := attribute(ctaTupleOrig|unix.NLA_F_NESTED, c.tuple)
			if c.zone != nil {
				attrs = append(attrs, attribute(ctaZone, c.zone)...)
			}
			doomed = append(doomed, attrs)
			families = append(families, c.family)
		})
		if err != nil {
			return err
		}
		deleted := 0
		for i, attrs := range doomed {
			if err := ctSend(fd, ctMsgDelete, unix.NLM_F_REQUEST|unix.NLM_F_ACK, families[i], attrs); err != nil {
				return fmt.Errorf("delete connection: %w", err)
			}
			err := ctReceive(ctx, fd, func([]byte) {})
			switch {
			case err == nil:
				deleted++
			case !errors.Is(err, unix.ENOENT):
				return fmt.Errorf("delete connection: %w", err)
			}
		}
		if !more || deleted == 0 {
			return nil
		}
	}
}
