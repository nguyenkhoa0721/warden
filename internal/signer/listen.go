package signer

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"slices"
	"sync"
)

const maxConnections = 32

// Listen opens the Unix socket with mode 0660 and accepts only peers whose user
// ID the kernel reports as one of allowed. group, unless negative, is given the
// socket.
func Listen(path string, group int, allowed []uint32, log *slog.Logger) (net.Listener, error) {
	if len(allowed) == 0 {
		return nil, errors.New("signer: no user is allowed to connect")
	}
	// A socket left behind by a crash is removed; anything else is not.
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&fs.ModeSocket == 0 {
			return nil, fmt.Errorf("signer: %s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("signer: remove old socket: %w", err)
		}
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("signer: listen: %w", err)
	}
	if group >= 0 {
		err = os.Chown(path, -1, group)
	}
	if err = errors.Join(err, os.Chmod(path, 0o660)); err != nil {
		l.Close()
		return nil, fmt.Errorf("signer: set socket permissions: %w", err)
	}
	return &peerListener{Listener: l, allowed: slices.Clone(allowed), log: log, slots: make(chan struct{}, maxConnections)}, nil
}

type peerListener struct {
	net.Listener
	allowed []uint32
	log     *slog.Logger
	slots   chan struct{}
}

// Accept drops unknown peers before a byte of theirs is read.
func (l *peerListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uid, err := peerUID(c)
		if err != nil || !slices.Contains(l.allowed, uid) {
			l.log.Warn("refused socket peer", "uid", uid, "error", err)
			c.Close()
			continue
		}
		select {
		case l.slots <- struct{}{}:
			return &peerConn{Conn: c, release: sync.OnceFunc(func() { <-l.slots })}, nil
		default:
			c.Close()
		}
	}
}

type peerConn struct {
	net.Conn
	release func()
}

func (c *peerConn) Close() error {
	defer c.release()
	return c.Conn.Close()
}
