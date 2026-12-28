package check_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"warden/internal/agent/check"
	"warden/internal/agent/dockerapi"
	"warden/internal/agent/watch"
	"warden/internal/agent/watch/files"
)

func write(t *testing.T, root, p, content string) {
	t.Helper()
	full := filepath.Join(root, p)
	os.MkdirAll(filepath.Dir(full), 0o755)
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func setup(t *testing.T, o check.Options) (*check.Runner, string) {
	t.Helper()
	root := t.TempDir()
	fsys, err := watch.OpenFS(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fsys.Close() })
	o.FS = fsys
	return check.New(o), root
}

// run returns the result with each finding as "level|title|value,value".
func run(t *testing.T, r *check.Runner, name string, keys ...string) (check.Result, []string) {
	t.Helper()
	b, err := r.Run(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > check.MaxOutput {
		t.Fatalf("%d bytes", len(b))
	}
	var res check.Result
	if err := json.Unmarshal(b, &res); err != nil || res.Check != name {
		t.Fatal(err, res.Check)
	}
	var out []string
	for _, f := range res.Findings {
		var v []string
		for _, k := range keys {
			v = append(v, f.Untrusted[k])
		}
		out = append(out, f.Level+"|"+f.Title+"|"+strings.Join(v, ","))
	}
	return res, out
}

func expect(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestSSHD(t *testing.T) {
	effective := "port 22\npermitrootlogin yes\npasswordauthentication yes\npermitemptypasswords no\nloglevel VERBOSE\nmaxauthtries 6\n"
	fail := false
	r, root := setup(t, check.Options{Command: func(_ context.Context, program string, args ...string) ([]byte, error) {
		if program != "/usr/sbin/sshd" || !slices.Equal(args, []string{"-T"}) {
			t.Errorf("ran %s %v", program, args)
		}
		if fail {
			return nil, errors.New("exit 255")
		}
		return []byte(effective), nil
	}})
	res, got := run(t, r, check.SSHDConfig, "setting")
	if res.OK {
		t.Error("ok")
	}
	expect(t, got, "danger|Root can log in with a password|permitrootlogin",
		"warning|SSH allows password logins|passwordauthentication")

	fail = true
	write(t, root, "etc/ssh/sshd_config", "Include sshd_config.d/*.conf\nPasswordAuthentication yes\nLogLevel VERBOSE\nMatch User x\n  PermitEmptyPasswords yes\n")
	write(t, root, "etc/ssh/sshd_config.d/50.conf", "PasswordAuthentication no\nKbdInteractiveAuthentication=no\n")
	res, got = run(t, r, check.SSHDConfig, "setting")
	if !res.OK {
		t.Error("the included file comes first, so nothing is risky")
	}
	expect(t, got, "info|SSH configuration read from file|", "info|The SSH configuration has a Match block|")

	os.Remove(filepath.Join(root, "etc/ssh/sshd_config"))
	res, got = run(t, r, check.SSHDConfig)
	if res.OK {
		t.Error("a check that could not look is not ok")
	}
	expect(t, got, "warning|Could not run a check|")
}

func TestUpdates(t *testing.T) {
	out := "Inst libssl3 [3.0.1] (3.0.2 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n" +
		"Inst vim [1] (2 Ubuntu:24.04/noble-updates [amd64])\nInst new (1.0 Debian-Security:12/stable-security [amd64])\nConf libssl3 (3.0.2)\n"
	now := time.Now()
	r, root := setup(t, check.Options{Now: func() time.Time { return now },
		Command: func(_ context.Context, program string, args ...string) ([]byte, error) {
			if program != "/usr/bin/apt-get" || !slices.Contains(args, "--simulate") || !slices.Contains(args, "Debug::NoLocking=true") {
				t.Errorf("ran %s %v", program, args)
			}
			return []byte(out), nil
		}})
	write(t, root, "usr/bin/apt-get", "")
	write(t, root, "var/lib/apt/lists/x_Packages", "")
	_, got := run(t, r, check.PendingUpdates, "package", "installed", "available")
	expect(t, got, "warning|Security updates are not installed|libssl3,3.0.1,3.0.2", "warning|Security updates are not installed|new,,1.0")
	now = now.Add(30 * 24 * time.Hour)
	out = ""
	_, got = run(t, r, check.PendingUpdates)
	expect(t, got, "warning|Package list is stale|")
}

type docker struct {
	list []dockerapi.Container
	err  error
}

func (d docker) Containers(context.Context) ([]dockerapi.Container, error) { return d.list, d.err }

func TestDocker(t *testing.T) {
	r, _ := setup(t, check.Options{Docker: docker{list: []dockerapi.Container{
		{Name: "safe", Ports: []dockerapi.Port{{IP: "127.0.0.1", PublicPort: 80, Protocol: "tcp"}}},
		{Name: "web", NetworkMode: "host", PIDMode: "host", Ports: []dockerapi.Port{
			{IP: "0.0.0.0", PublicPort: 80, Protocol: "tcp"}, {IP: "::", PublicPort: 80, Protocol: "tcp"}}},
		{Name: "root", Privileged: true, Mounts: []dockerapi.Mount{{Source: "/"}, {Source: "/var/run/docker.sock"}, {Source: "/data"}}},
	}}})
	_, got := run(t, r, check.DockerExposure, "container", "ports", "path")
	expect(t, got,
		"danger|Container runs in privileged mode|root,,",
		"danger|Container mounts the whole disk of the server|root,,/",
		"danger|Container can reach the Docker socket|root,,/var/run/docker.sock",
		"warning|Container shares the network of the server|web,,",
		"warning|Container can see every process on the server|web,,",
		"warning|Container listens on every address|web,80/tcp,")
	r, _ = setup(t, check.Options{Docker: docker{err: dockerapi.ErrUnavailable}})
	res, got := run(t, r, check.DockerExposure)
	if !res.OK {
		t.Error("no Docker is not a problem")
	}
	expect(t, got, "info|No Docker|")
}

func TestPortsAndBound(t *testing.T) {
	r, root := setup(t, check.Options{})
	row := func(addr string, inode int) string {
		return fmt.Sprintf("0: %s 00000000:0000 0A 0:0 0:0 0 0 0 %d 1\n", addr, inode)
	}
	table := row("00000000:1538", 9) + row("0100007F:0050", 2) + row("0500000A:0050", 3)
	write(t, root, "proc/net/tcp", table)
	_, got := run(t, r, check.ListeningPorts, "address", "port")
	expect(t, got, "warning|Database or admin service listens publicly|0.0.0.0,5432", "info|Listening on a private address|10.0.0.5,80")
	for i := range 3000 {
		table += row(fmt.Sprintf("00000000:%04X", 1000+i), 100+i)
	}
	write(t, root, "proc/net/tcp", table)
	res, got := run(t, r, check.ListeningPorts)
	if !strings.HasPrefix(got[0], "warning|") || res.Findings[len(res.Findings)-1].Title != "Result truncated" {
		t.Errorf("first %s, last %s", got[0], got[len(got)-1])
	}
}

func TestIntegrityChangesNothing(t *testing.T) {
	base := &watch.MemoryBaseline{}
	r, root := setup(t, check.Options{Baseline: base, Targets: []files.Target{{Path: "/etc/x", Dir: true}},
		VerifyPackages: func(context.Context) (map[string]string, error) {
			return map[string]string{"/usr/bin/ls": "modified", "/usr/sbin/sshd": "missing"}, nil
		}})
	for range 2 { // the same every time
		_, got := run(t, r, check.PackageIntegrity, "path")
		expect(t, got, "danger|A file from an installed package was modified|/usr/bin/ls", "danger|A file from an installed package is missing|/usr/sbin/sshd")
	}
	if _, found, _ := base.Load(context.Background(), "packages"); found {
		t.Error("baseline written")
	}
	_, got := run(t, r, check.FileIntegrity)
	expect(t, got, "warning|No baseline to compare against yet|")
	base.Save(context.Background(), "files", map[string]string{"/etc/x/gone": watch.FileState{Type: watch.TypeFile, SHA256: "00"}.Encode()})
	write(t, root, "etc/x/new", "secret")
	for range 2 {
		b, err := r.Run(context.Background(), check.FileIntegrity)
		if err != nil || strings.Contains(string(b), "secret") {
			t.Fatal(err, string(b))
		}
		_, got = run(t, r, check.FileIntegrity, "path")
		expect(t, got, "warning|File removed|/etc/x/gone", "warning|New file appeared|/etc/x/new")
	}
}

func TestRefusals(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	r, _ := setup(t, check.Options{VerifyPackages: func(ctx context.Context) (map[string]string, error) {
		close(started)
		<-release
		return nil, nil
	}})
	var unknown *check.UnknownError
	if _, err := r.Run(context.Background(), "rm -rf"); !errors.As(err, &unknown) {
		t.Errorf("unknown name: %v", err)
	}
	done := make(chan error)
	go func() {
		_, err := r.Run(context.Background(), check.PackageIntegrity)
		done <- err
	}()
	<-started
	if _, err := r.Run(context.Background(), check.ListeningPorts); !errors.Is(err, check.ErrBusy) {
		t.Errorf("second check: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Error(err)
	}
	if len(check.Names()) != 8 || !slices.IsSorted(check.Names()) {
		t.Error(check.Names())
	}
}

func TestSSHKeys(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	r, root := setup(t, check.Options{})
	write(t, root, "etc/passwd", "root:x:0:0::/root:/bin/bash\nann:x:1:1::/home/ann:/bin/sh\neve:x:2:2::/home/eve:/bin/sh\nsvc:x:3:3::/home/svc:/usr/sbin/nologin\n")
	write(t, root, "root/.ssh/authorized_keys", "# c\n"+line+" admin@laptop\nnot a key\n")
	write(t, root, "home/svc/.ssh/authorized_keys", line+"\n")
	write(t, root, "home/ann/x", "")
	write(t, root, "home/eve/.ssh/x", "")
	// A user points at root's keys.
	if err := os.Symlink("../../root/.ssh", filepath.Join(root, "home/ann/.ssh")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../../root/.ssh/authorized_keys", filepath.Join(root, "home/eve/.ssh/authorized_keys")); err != nil {
		t.Fatal(err)
	}
	res, got := run(t, r, check.SSHKeys, "user", "type", "fingerprint", "comment")
	expect(t, got,
		"warning|SSH keys could not be read safely|ann,,,",
		"warning|SSH keys could not be read safely|eve,,,",
		"info|SSH key is authorized|root,ssh-ed25519,"+ssh.FingerprintSHA256(key)+",admin@laptop",
		// An account without a shell can still forward connections.
		"info|SSH key is authorized|svc,ssh-ed25519,"+ssh.FingerprintSHA256(key)+",")
	b, _ := json.Marshal(res)
	if strings.Contains(string(b), strings.Fields(line)[1]) {
		t.Error("key material in the result")
	}
}

func TestWAFRequests(t *testing.T) {
	var args []string
	r, root := setup(t, check.Options{Command: func(_ context.Context, program string, a ...string) ([]byte, error) {
		args = append([]string{program}, a...)
		return []byte(`[{"scenario":"x"}]`), nil
	}})
	_, got := run(t, r, check.WAFRequests, "rule")
	expect(t, got, "info|CrowdSec is not installed|")
	write(t, root, "usr/bin/cscli", "")
	_, got = run(t, r, check.WAFRequests, "rule")
	expect(t, got, "info|A web request matched a filtering rule|x")
	if strings.Join(args, " ") != "/usr/bin/cscli alerts list --kind waf -o json --limit 100" {
		t.Error(args)
	}
}

func TestPendingSecurityUpdates(t *testing.T) {
	r, root := setup(t, check.Options{Command: func(_ context.Context, program string, _ ...string) ([]byte, error) {
		if program == "/usr/bin/rpm" {
			return []byte("openssl.x86_64 3.0.7-25.el9\n"), nil
		}
		return []byte("RHSA-1 Important/Sec. openssl-1:3.0.7-27.el9.x86_64\nRHSA-2 Low/Sec.  openssl-1:3.0.7-27.el9.x86_64\n"), nil
	}})
	write(t, root, "usr/bin/dnf", "")
	_, got := run(t, r, check.PendingUpdates, "package", "installed", "available")
	expect(t, got, "warning|Security updates are not installed|openssl,3.0.7-25.el9,1:3.0.7-27.el9")
	manager, names, err := r.PendingSecurityUpdates(context.Background())
	if err != nil || manager != "dnf" || !slices.Equal(names, []string{"openssl"}) {
		t.Error(manager, names, err)
	}
}
