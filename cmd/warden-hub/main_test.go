package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func credentials(t *testing.T, mode os.FileMode, key []byte) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "master-key")
	if err := os.WriteFile(path, key, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return dir
}

// The environment the installer writes.
func environment(dir string, more ...string) []string {
	return append([]string{"PATH=/bin", "CREDENTIALS_DIRECTORY=" + dir, "WARDEN_PUBLIC_URL=https://hub.example.com",
		"WARDEN_RP_ID=example.com", "WARDEN_HTTP_LISTEN=127.0.0.1:8480", "WARDEN_AGENT_LISTEN=:8443",
		"WARDEN_ENROLL_LISTEN=:8444", "WARDEN_STATE_DIR=/var/lib/warden-hub",
		"WARDEN_SIGNER_SOCKET=/run/warden-signer/signer.sock"}, more...)
}

func TestTheInstallersEnvironmentLoads(t *testing.T) {
	c, err := load("", environment(credentials(t, 0o400, make([]byte, 32))))
	if err != nil {
		t.Fatal(err)
	}
	if c.app.PublicURL != "https://hub.example.com" || c.app.Standby || len(c.app.TrustedProxies) != 0 ||
		c.app.Replica != nil || c.app.EnrollAddr != "" || len(c.warnings) != 0 || !c.app.Outbound {
		t.Fatalf("%+v", c)
	}
}

func TestFileAndEnvironment(t *testing.T) {
	file := filepath.Join(t.TempDir(), "hub.env")
	os.WriteFile(file, []byte("# hub\nWARDEN_RP_ID=other.com\nWARDEN_TRUSTED_PROXY=\"127.0.0.1, ::1\"\n"+
		"WARDEN_ENROLL_LISTEN=:9444\n"), 0o600)
	env := []string{"CREDENTIALS_DIRECTORY=" + credentials(t, 0o440, make([]byte, 32)),
		"WARDEN_PUBLIC_URL=https://hub.example.com", "WARDEN_RP_ID=example.com"}
	c, err := load(file, env)
	if err != nil {
		t.Fatal(err)
	}
	if c.app.RPID != "example.com" || len(c.app.TrustedProxies) != 2 || c.app.EnrollAddr != "hub.example.com:9444" {
		t.Fatalf("%+v", c.app)
	}
}

func TestAgentsEnrollWhereTheyConnect(t *testing.T) {
	dir := credentials(t, 0o400, make([]byte, 32))
	for name, tc := range map[string]struct{ agentURL, want string }{
		"unset":        {"", ""},
		"another name": {"https://agents.example.com:8443", "agents.example.com:8444"},
		"an address":   {"https://203.0.113.7:8443", "203.0.113.7:8444"},
	} {
		t.Run(name, func(t *testing.T) {
			c, err := load("", environment(dir, "WARDEN_AGENT_URL="+tc.agentURL))
			if err != nil {
				t.Fatal(err)
			}
			if c.app.EnrollAddr != tc.want {
				t.Fatalf("enroll at %q, want %q", c.app.EnrollAddr, tc.want)
			}
		})
	}
}

func TestRefusedConfiguration(t *testing.T) {
	good := credentials(t, 0o400, make([]byte, 32))
	for name, env := range map[string][]string{
		"misspelled":         environment(good, "WARDEN_PUBLIC_ULR=x"),
		"listen":             environment(good, "WARDEN_AGENT_LISTEN=8443"),
		"half a certificate": environment(good, "WARDEN_TLS_CERT=/c"),
		"role":               environment(good, "WARDEN_ROLE=both"),
		"proxy is everybody": environment(good, "WARDEN_TRUSTED_PROXY=0.0.0.0/0"),
		"proxy is a name":    environment(good, "WARDEN_TRUSTED_PROXY=caddy"),
		"boolean":            environment(good, "WARDEN_RECORD_TERMINALS=yes"),
		"relative state":     environment(good, "WARDEN_STATE_DIR=state"),
		"no credentials":     environment(""),
		"short key":          environment(credentials(t, 0o400, []byte("short"))),
		"world readable key": environment(credentials(t, 0o444, make([]byte, 32))),
		"missing peer":       environment(good, "WARDEN_PEER_FILE=/nonexistent"),
		"relative replica":   environment(good, "WARDEN_REPLICA_CONFIG=litestream.yml"),
	} {
		if _, err := load("", env); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	for _, file := range []string{"nonsense", "OTHER=1", "WARDEN_RP_ID=a\nWARDEN_RP_ID=b"} {
		if _, err := parseFile(strings.NewReader(file)); err == nil {
			t.Errorf("file %q was accepted", file)
		}
	}
}

func TestCommands(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), []string{"version"}, nil, &out, io.Discard); err != nil || out.Len() == 0 {
		t.Fatal(err)
	}
	for _, args := range [][]string{nil, {"nonsense"}, {"run", "extra"}} {
		if err := run(context.Background(), args, nil, &out, io.Discard); err == nil {
			t.Errorf("%q was accepted", args)
		}
	}
}

func TestConnectionsAreBounded(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := limit(inner, 1)
	defer l.Close()
	accepted := make(chan net.Conn, 3)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				close(accepted)
				return
			}
			accepted <- c
		}
	}()
	dial := func() net.Conn {
		c, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	dial()
	first := <-accepted
	refused := dial()
	if _, err := refused.Read(make([]byte, 1)); err == nil {
		t.Fatal("a connection over the bound stayed open")
	}
	first.Close()
	first.Close() // releases one slot, not two
	dial()
	(<-accepted).Close()
}

func FuzzParseFile(f *testing.F) {
	f.Add("WARDEN_RP_ID=a\n# c\n")
	f.Add("=\"")
	f.Fuzz(func(t *testing.T, in string) {
		out, err := parseFile(strings.NewReader(in))
		for k := range out {
			if _, known := settings[k]; err == nil && !known {
				t.Fatalf("unknown key %q", k)
			}
		}
	})
}
