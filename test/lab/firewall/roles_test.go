//go:build lab

package firewalllab

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"

	"warden/internal/agent/firewall"
)

// The test binary is also the servers and clients of the lab, run in other
// network namespaces, and the agent that gets killed.
func role(name string) {
	args := os.Args[1:]
	switch name {
	case "serve": // address...
		for _, a := range args {
			serve(a)
		}
		fmt.Println("ready")
		select {}
	case "dial": // source destination
		c, err := dial(args[0], args[1])
		if err == nil {
			err = ping(c, bufio.NewReader(c))
		}
		if err != nil {
			os.Exit(1)
		}
	case "hold": // source destination: one "ping" per line on stdin
		c, err := dial(args[0], args[1])
		if err != nil {
			fmt.Println("cut")
			return
		}
		r := bufio.NewReader(c)
		fmt.Println("ready")
		for in := bufio.NewScanner(os.Stdin); in.Scan(); {
			if in.Text() == "listen" { // wait for the server to speak first
				_ = c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
				if _, err := r.ReadString('\n'); err != nil {
					fmt.Println("cut")
				} else {
					fmt.Println("ok")
				}
				continue
			}
			if ping(c, r) != nil {
				fmt.Println("cut")
			} else {
				fmt.Println("ok")
			}
		}
	case "scan": // source host
		var wg sync.WaitGroup
		slots := make(chan struct{}, 512)
		for port := 1; port <= 65535; port++ {
			slots <- struct{}{}
			wg.Add(1)
			go func() {
				defer func() { <-slots; wg.Done() }()
				d := net.Dialer{Timeout: 20 * time.Millisecond, LocalAddr: local(args[0])}
				if c, err := d.Dial("tcp", net.JoinHostPort(args[1], strconv.Itoa(port))); err == nil {
					c.Close()
				}
			}()
		}
		wg.Wait()
	case "agent": // stateDir spec-marshalled-file
		m, err := firewall.New(options(args[0]))
		check(err)
		cmd := readApply(args[1])
		cmd.ConfirmWithin = durationpb.New(firewall.MinConfirmWithin)
		_, err = m.Apply(context.Background(), cmd)
		check(err)
		fmt.Println("ready")
		select {}
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(3)
	}
}

func serve(addr string) {
	l, err := net.Listen("tcp", addr)
	check(err)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				// "push" asks the server to speak again on its own, later.
				for in := bufio.NewScanner(c); in.Scan(); {
					fmt.Fprintln(c, "pong")
					if in.Text() == "push" {
						go func() {
							for range 50 {
								time.Sleep(100 * time.Millisecond)
								fmt.Fprintln(c, "pushed")
							}
						}()
					}
				}
			}()
		}
	}()
}

func local(source string) net.Addr {
	if source == "-" {
		return nil
	}
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(source), 0))
}

func dial(source, destination string) (net.Conn, error) {
	d := net.Dialer{Timeout: 700 * time.Millisecond, LocalAddr: local(source)}
	return d.Dial("tcp", destination)
}

func ping(c net.Conn, r *bufio.Reader) error {
	_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	if _, err := fmt.Fprintln(c, "ping"); err != nil {
		return err
	}
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return err
		}
		if strings.TrimSpace(line) == "pong" {
			return nil
		}
	}
}
