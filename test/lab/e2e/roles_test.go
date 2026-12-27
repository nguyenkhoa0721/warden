//go:build lab

package e2e

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const decisionsFile = "/root/decisions.json"

func splitFields(s string) []string { return strings.Fields(s) }

// serveDecisions answers like CrowdSec's decision stream: every decision of the
// file as new, and nothing deleted.
func serveDecisions(w http.ResponseWriter, _ *http.Request) {
	var list []json.RawMessage
	if b, err := os.ReadFile(decisionsFile); err == nil {
		_ = json.Unmarshal(b, &list)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"new": list, "deleted": []any{}})
}

// scenarioRole is the programs the scenarios run inside nodes: listeners that
// stand for applications, clients of them, and a stand-in for a miner.
func scenarioRole(ctx context.Context, role string) {
	args := os.Args[1:]
	switch role {
	case "listen": // ADDR...: a server that sends back what it gets
		for _, a := range args {
			l, err := net.Listen("tcp", a)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			go func() {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
				}
			}()
		}
		select {}
	case "dial": // ADDR: prints "ok" or the error
		if err := echo(args[0], 2*time.Second); err != nil {
			fmt.Println(err)
			return
		}
		fmt.Println("ok")
	case "connect": // ADDR
		c, err := net.DialTimeout("tcp", args[0], 2*time.Second)
		if err != nil {
			fmt.Println(err)
			return
		}
		_ = c.Close()
		fmt.Println("ok")
	case "pulse": // ADDR: one exchange every 100ms on new connections, one line each
		for {
			start := time.Now()
			err := echo(args[0], 500*time.Millisecond)
			fmt.Println(start.UnixMilli(), err == nil)
			time.Sleep(time.Until(start.Add(100 * time.Millisecond)))
		}
	case "stream": // ADDR SECONDS: throughput in bytes per second
		c, err := net.DialTimeout("tcp", args[0], 3*time.Second)
		if err != nil {
			fmt.Println(err)
			return
		}
		seconds, _ := strconv.Atoi(args[1])
		var n int64
		done := make(chan struct{})
		go func() {
			defer close(done)
			buf := make([]byte, 64<<10)
			for {
				k, err := c.Read(buf)
				n += int64(k)
				if err != nil {
					return
				}
			}
		}()
		buf := make([]byte, 64<<10)
		end := time.Now().Add(time.Duration(seconds) * time.Second)
		for time.Now().Before(end) {
			_ = c.SetWriteDeadline(end)
			if _, err := c.Write(buf); err != nil {
				break
			}
		}
		_ = c.(*net.TCPConn).CloseWrite()
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		<-done
		fmt.Println(n / int64(seconds))
	case "caddy": // stands in for Caddy in front of a hub: TLS on 443 to the loopback listener
		caddy(args)
	case "mcpprobe": // IP: what /mcp answers to a stranger
		c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "hub.warden.test"}}}
		req, _ := http.NewRequest("POST", "https://"+args[len(args)-1]+"/mcp", strings.NewReader("{}"))
		req.Host = "hub.warden.test"
		res, err := c.Do(req)
		if err != nil {
			fmt.Println("error:", err)
		} else {
			fmt.Println(res.StatusCode)
			_ = res.Body.Close()
		}
	case "mine": // ADDR: burns a core and keeps a connection to a "pool" open
		c, err := net.Dial("tcp", args[len(args)-1])
		if err == nil {
			defer c.Close()
			go func() {
				s := bufio.NewScanner(c)
				for s.Scan() {
				}
			}()
		}
		for x := 0; ; x++ {
			if x%(1<<28) == 0 && c != nil {
				_, _ = c.Write([]byte("{}\n"))
			}
		}
	}
	_ = ctx
}

// echo connects and expects its own bytes back.
func echo(addr string, limit time.Duration) error {
	c, err := net.DialTimeout("tcp", addr, limit)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(limit))
	if _, err := c.Write([]byte("ping\n")); err != nil {
		return err
	}
	_, err = bufio.NewReader(c).ReadString('\n')
	return err
}

// caddy does what deploy/hub/Caddyfile asks of the real one. "validate" only
// has to succeed.
func caddy(args []string) {
	if len(args) == 0 || args[0] != "run" {
		return
	}
	raw, err := os.ReadFile(args[len(args)-1])
	if err != nil {
		os.Exit(1)
	}
	var cert, key string
	for _, line := range strings.Split(string(raw), "\n") {
		if f := strings.Fields(line); len(f) == 3 && f[0] == "tls" {
			cert, key = f[1], f[2]
		}
	}
	target := &url.URL{Scheme: "http", Host: "127.0.0.1:8480"}
	proxy := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(target)
		r.Out.Host = r.In.Host
		r.SetXForwarded()
	}}
	srv := &http.Server{Addr: ":443", Handler: proxy, ReadHeaderTimeout: 10 * time.Second}
	if err := srv.ListenAndServeTLS(cert, key); err != nil {
		os.Exit(1)
	}
}
