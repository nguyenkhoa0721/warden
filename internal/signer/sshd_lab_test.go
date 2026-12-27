//go:build lab && linux

package signer_test

import (
	"crypto/ed25519"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"warden/internal/signer/sshprincipal"
)

// TestSSHDAcceptsCertificate runs a throwaway sshd on its own port with its own
// configuration; the system one is not touched.
func TestSSHDAcceptsCertificate(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	e := newEnv(t)
	e.now = time.Now()
	certFor := func(serverID, principal, terminal string) ssh.Signer {
		req, user := sshRequest(t, e)
		req.ServerID, req.Principal, req.TerminalID, req.TunnelPayload = serverID, principal, terminal, nil
		res, err := issue(e, e.owner, req)
		if err != nil {
			t.Fatal(err)
		}
		parsed, _, _, _, err := ssh.ParseAuthorizedKey(res.Certificate)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewCertSigner(parsed.(*ssh.Certificate), user)
		if err != nil {
			t.Fatal(err)
		}
		return signer
	}
	certSigner := certFor("srv_1", "root", "term_1")

	// sshd refuses a CA file below a world writable directory such as /tmp.
	dir, err := os.MkdirTemp("/run", "warden-lab-sshd-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.MkdirAll("/run/sshd", 0o755); err != nil {
		t.Fatal(err)
	}
	_, hostKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(hostKey, "")
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := free.Addr().(*net.TCPAddr).Port
	free.Close()
	config := fmt.Sprintf(`Port %d
ListenAddress 0.0.0.0
HostKey %s/host
PidFile %s/pid
%sAuthorizedKeysFile none
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
`, port, dir, dir, strings.ReplaceAll(sshprincipal.Fragment, sshprincipal.Dir, dir))
	// The files a server gets, under dir instead of /etc/ssh/warden.
	principals := filepath.Join(dir, "principals")
	for _, d := range []string{dir, principals} {
		if err := os.MkdirAll(d, sshprincipal.DirMode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, sshprincipal.DirMode); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"root", "nobody"} {
		file, content, err := sshprincipal.File("srv_1", name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(principals, filepath.Base(file)), content, sshprincipal.FileMode); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range map[string][]byte{
		"host": pem.EncodeToMemory(block), "ca.pub": []byte(e.s.PublicKeys().SSHCAAuthorized + "\n"), "sshd_config": []byte(config),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	logs, err := os.Create(filepath.Join(dir, "log"))
	if err != nil {
		t.Fatal(err)
	}
	defer logs.Close()
	sshd := exec.Command("/usr/sbin/sshd", "-D", "-e", "-f", filepath.Join(dir, "sshd_config"))
	sshd.Stderr = logs
	if err := sshd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sshd.Process.Kill(); sshd.Wait() })

	connect := func(ip, name string, certSigner ssh.Signer) (*ssh.Client, error) {
		var conn net.Conn
		var err error
		// Waiting for a process we do not control to start listening.
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if conn, err = net.Dial("tcp", net.JoinHostPort(ip, fmt.Sprint(port))); err == nil || time.Now().After(deadline) {
				break
			}
		}
		if err != nil {
			return nil, err
		}
		c, chans, reqs, err := ssh.NewClientConn(conn, ip, &ssh.ClientConfig{
			User: name, Auth: []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
			HostKeyCallback: ssh.FixedHostKey(host.PublicKey()), Timeout: 5 * time.Second,
		})
		if err != nil {
			conn.Close()
			return nil, err
		}
		return ssh.NewClient(c, chans, reqs), nil
	}
	dump := func() string { b, _ := os.ReadFile(logs.Name()); return string(b) }

	client, err := connect("127.0.0.1", "root", certSigner)
	if err != nil {
		t.Fatalf("%v\n%s", err, dump())
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := session.RequestPty("xterm", 24, 80, nil); err != nil {
		t.Fatalf("pty: %v", err)
	}
	if out, err := session.Output("echo ok"); err != nil || string(out) != "ok\r\n" {
		t.Fatalf("%q %v\n%s", out, err, dump())
	}
	if _, err := client.Listen("tcp", "127.0.0.1:0"); err == nil {
		t.Error("port forwarding was allowed")
	}
	if c, err := connect("127.0.0.1", "nobody", certSigner); err == nil {
		c.Close()
		t.Error("accepted another user")
	}
	// sshd reads the file as the user, so a user other than root shows that
	// the modes are enough.
	if c, err := connect("127.0.0.1", "nobody", certFor("srv_1", "nobody", "term_2")); err != nil {
		t.Errorf("unprivileged user: %v\n%s", err, dump())
	} else {
		c.Close()
	}
	if c, err := connect("127.0.0.1", "root", certFor("srv_2", "root", "term_3")); err == nil {
		c.Close()
		t.Error("accepted a certificate issued for another server")
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if ip, ok := a.(*net.IPNet); ok && ip.IP.To4() != nil && !ip.IP.IsLoopback() {
			if c, err := connect(ip.IP.String(), "root", certSigner); err == nil {
				c.Close()
				t.Errorf("accepted from %s", ip.IP)
			}
			break
		}
	}
}
