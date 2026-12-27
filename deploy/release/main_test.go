package main

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"warden/internal/hub/ha"
	"warden/internal/signer/sshprincipal"
)

func release(t *testing.T) (dir, keys string) {
	t.Helper()
	dir, keys = t.TempDir(), t.TempDir()
	if err := run([]string{"keygen", keys}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "warden-agent-linux-amd64"), []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := sign(dir, filepath.Join(keys, "release.key"), "1.2.3"); err != nil {
		t.Fatal(err)
	}
	return dir, keys
}

func TestVerify(t *testing.T) {
	tests := []struct {
		name   string
		break_ func(t *testing.T, dir, keys string)
		want   string
	}{
		{"untouched", func(*testing.T, string, string) {}, ""},
		{"changed file", func(t *testing.T, dir, _ string) { write(t, dir, "warden-agent-linux-amd64", "other") }, "does not match"},
		{"changed manifest", func(t *testing.T, dir, _ string) { write(t, dir, manifestName, header+"\nversion 9\n") }, "bad signature"},
		{"other key", func(t *testing.T, _, keys string) {
			other := t.TempDir()
			if err := keygen(other); err != nil {
				t.Fatal(err)
			}
			b, _ := os.ReadFile(filepath.Join(other, "release.pub"))
			write(t, keys, "release.pub", string(b))
		}, "bad signature"},
		{"file replaced by link", func(t *testing.T, dir, _ string) {
			p := filepath.Join(dir, "warden-agent-linux-amd64")
			os.Remove(p)
			if err := os.Symlink("/etc/hosts", p); err != nil {
				t.Fatal(err)
			}
		}, "not a regular file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir, keys := release(t)
			tt.break_(t, dir, keys)
			version, _, err := verify(dir, filepath.Join(keys, "release.pub"))
			if tt.want == "" {
				if err != nil || version != "1.2.3" {
					t.Fatalf("verify = %q, %v", version, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("verify error = %v, want %q", err, tt.want)
			}
		})
	}
}

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSignRefuses(t *testing.T) {
	_, keys := release(t)
	key := filepath.Join(keys, "release.key")
	hidden := t.TempDir()
	write(t, hidden, ".env", "x")
	for name, err := range map[string]error{
		"bad version": sign(t.TempDir(), key, "a b"),
		"empty":       sign(t.TempDir(), key, "1"),
		"hidden file": sign(hidden, key, "1"),
		"overwrite":   keygen(keys),
	} {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The installer writes the sshd fragment itself, so it must be byte for byte
// what the agent and the signer expect.
func TestInstallerMatchesSSHContract(t *testing.T) {
	b, err := os.ReadFile("../install-agent.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, found := strings.Cut(string(b), "<<'FRAGMENT'\n")
	got, _, closed := strings.Cut(rest, "FRAGMENT\n")
	if !found || !closed {
		t.Fatal("install-agent.sh has no FRAGMENT here-document")
	}
	if got != sshprincipal.Fragment {
		t.Errorf("fragment in install-agent.sh:\n%q\nwant:\n%q", got, sshprincipal.Fragment)
	}
	if !strings.Contains(string(b), "FRAGMENT="+sshprincipal.FragmentPath+"\n") {
		t.Errorf("install-agent.sh does not use %s", sshprincipal.FragmentPath)
	}
}

// The shipped Litestream example has the shape the hub itself writes, which is
// the one its replication checks are built for.
func TestLitestreamExampleMatchesHub(t *testing.T) {
	want, err := ha.ReplicaConfig{DBPath: "/var/lib/warden-hub/core.db", Type: "s3",
		Bucket: "CHANGE-ME", Path: "hub-a", Endpoint: "https://CHANGE-ME"}.YAML()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("../hub/litestream.yml")
	if err != nil {
		t.Fatal(err)
	}
	var got strings.Builder
	for line := range strings.Lines(string(b)) {
		if !strings.HasPrefix(line, "#") {
			got.WriteString(line)
		}
	}
	if got.String() != string(want) {
		t.Errorf("litestream.yml:\n%s\nthe hub writes:\n%s", got.String(), want)
	}
}

// Both installers refuse a release older than what runs, also after a
// self-update that left the recorded version behind.
func TestHighestInstalledVersion(t *testing.T) {
	function := ""
	for _, script := range []string{"../install-agent.sh", "../install-hub.sh"} {
		b, err := os.ReadFile(script)
		if err != nil {
			t.Fatal(err)
		}
		start := strings.Index(string(b), "highest_version() {")
		if start < 0 {
			t.Fatalf("%s has no highest_version", script)
		}
		body, _, _ := strings.Cut(string(b)[start:], "\n}\n")
		if function != "" && body+"\n}\n" != function {
			t.Fatal("the two installers compare versions differently")
		}
		function = body + "\n}\n"
	}

	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+content+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// macOS has no timeout; the limit itself is coreutils' to keep.
	write("timeout", `shift; exec "$@"`)
	for _, c := range []struct{ name, recorded, program, want string }{
		{"after a self-update", "0.1.0", "echo 0.2.0", "0.2.0"},
		{"record is newer", "0.10.0", "echo 0.9.0", "0.10.0"},
		{"program fails", "0.1.0", "exit 1", "0.1.0"},
		{"program prints nonsense", "0.1.0", "echo 'zz 9; rm -rf /'", "0.1.0"},
		{"unstamped build", "0.1.0", "echo dev", "0.1.0"},
		{"nothing recorded", "", "echo 1.0.0", "1.0.0"},
		{"nothing at all", "", "", ""},
	} {
		program := filepath.Join(dir, "absent")
		if c.program != "" {
			program = write("program", c.program)
		}
		cmd := exec.Command("sh", "-c", "set -eu\n"+function+`highest_version "$1" "$2"`, "sh", c.recorded, program)
		cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
		out, _ := cmd.Output()
		if got := strings.TrimSpace(string(out)); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
