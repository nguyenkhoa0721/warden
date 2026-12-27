package terminal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"warden/internal/hub/ops"
)

var (
	errHostKey   = errors.New("terminal: the server's host key is not one its agent reported")
	errNoHostKey = errors.New("terminal: no host key is known for the server")
)

// tunnelConn gives the agent's tunnel the shape the SSH library wants. Closing
// it is the only way to end a wait, so deadlines do nothing.
type tunnelConn struct{ io.ReadWriteCloser }

type tunnelAddr string

func (a tunnelAddr) Network() string { return "tunnel" }
func (a tunnelAddr) String() string  { return string(a) }

func (c tunnelConn) LocalAddr() net.Addr             { return tunnelAddr("hub") }
func (c tunnelConn) RemoteAddr() net.Addr            { return tunnelAddr("sshd") }
func (c tunnelConn) SetDeadline(time.Time) error     { return nil }
func (c tunnelConn) SetReadDeadline(time.Time) error { return nil }
func (c tunnelConn) SetWriteDeadline(time.Time) error {
	return nil
}

// dial waits for the tunnel and signs in. The connection closes when ctx ends.
func (m *Manager) dial(ctx context.Context, t *ops.Terminal) (*ssh.Client, error) {
	waiting, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	known, err := m.cfg.HostKeys.HostKeys(waiting, t.ServerID)
	if err != nil {
		return nil, fmt.Errorf("read host keys: %w", err)
	}
	if len(known) == 0 {
		return nil, errNoHostKey
	}
	config := &ssh.ClientConfig{
		User: t.User,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(t.Signer)},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			seen := key.Marshal()
			if slices.ContainsFunc(known, func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), seen) }) {
				return nil
			}
			return errHostKey
		},
	}
	// Ask only for kinds of key that can be checked.
	for _, k := range known {
		if k.Type() == ssh.KeyAlgoRSA {
			config.HostKeyAlgorithms = append(config.HostKeyAlgorithms, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256)
		} else {
			config.HostKeyAlgorithms = append(config.HostKeyAlgorithms, k.Type())
		}
	}
	stream, err := t.Dial(waiting)
	if err != nil {
		return nil, fmt.Errorf("open tunnel: %w", err)
	}
	abort := context.AfterFunc(waiting, func() { stream.Close() })
	sc, channels, requests, err := ssh.NewClientConn(tunnelConn{stream}, t.ServerID, config)
	if !abort() && err == nil {
		sc.Close()
		err = waiting.Err()
	}
	if err != nil {
		stream.Close()
		return nil, fmt.Errorf("sign in: %w", err)
	}
	client := ssh.NewClient(sc, channels, requests)
	context.AfterFunc(ctx, func() { client.Close(); stream.Close() })
	return client, nil
}
