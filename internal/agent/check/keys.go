package check

import (
	"context"
	"encoding/base64"
	"errors"
	"io/fs"
	"path"
	"strings"

	"golang.org/x/crypto/ssh"

	"warden/internal/agent/collect"
	"warden/internal/agent/safefs"
)

const (
	maxAccounts = 1000
	maxKeyFile  = 1 << 20
	// So that one user's keys cannot crowd everybody else's out of the result.
	maxUserKeys = 20
)

// sshKeys lists the keys of every user, those without a shell included: sshd
// still lets their keys forward connections. The files are in
// directories the users control, so no link on the way is followed.
func (r *Runner) sshKeys(ctx context.Context) ([]Finding, error) {
	passwd, err := r.o.FS.Read("/etc/passwd", 4<<20)
	if err != nil {
		return nil, err
	}
	var findings []Finding
	accounts := 0
	for _, line := range strings.Split(string(passwd), "\n") {
		f := strings.Split(line, ":")
		if len(f) != 7 || f[0] == "" {
			continue
		}
		user, home := f[0], f[5]
		if !path.IsAbs(home) || path.Clean(home) != home || home == "/" {
			continue
		}
		if accounts++; accounts > maxAccounts {
			return findings, errors.New("too many accounts")
		}
		if ctx.Err() != nil {
			return findings, ctx.Err()
		}
		findings = append(findings, r.userKeys(user, path.Join(home, ".ssh"))...)
		// More than can be reported anyway; encode says how many were left out.
		if len(findings) > 4*maxFindings {
			break
		}
	}
	return findings, nil
}

func (r *Runner) userKeys(user, dir string) []Finding {
	unsafe := Finding{Level: LevelWarning, Title: "SSH keys could not be read safely",
		Detail:    "A link, a special file or an oversized file is where a user's authorized keys belong. Look at it on the server.",
		Untrusted: map[string]string{"user": user}}
	d, err := safefs.Open(r.o.FS.Host("/"), dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return []Finding{unsafe}
	}
	defer d.Close()
	var findings []Finding
	seen := map[string]bool{}
	for _, name := range []string{"authorized_keys", "authorized_keys2"} {
		data, _, err := d.Read(name, maxKeyFile)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			findings = append(findings, unsafe)
			continue
		}
		for line := range strings.Lines(string(data)) {
			line = strings.TrimSpace(line)
			if line == "" || line[0] == '#' {
				continue
			}
			key, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
			if err != nil {
				continue
			}
			fp := ssh.FingerprintSHA256(key)
			if seen[fp] {
				continue
			}
			seen[fp] = true
			if len(seen) > maxUserKeys {
				return append(findings, Finding{Level: LevelWarning, Title: "A user has more keys than are listed",
					Detail: "Look at the rest on the server.", Untrusted: map[string]string{"user": user}})
			}
			findings = append(findings, Finding{Level: LevelInfo, Title: "SSH key is authorized",
				Detail: "Remove a key nobody recognises.",
				Untrusted: map[string]string{"user": user, "type": key.Type(),
					"fingerprint": fp, "comment": keyComment(comment)}})
		}
	}
	return findings
}

// keyComment redacts a comment, which anyone who adds a key can write and which
// may hold anything, key material included.
func keyComment(c string) string {
	for _, w := range strings.Fields(c) {
		if _, err := base64.StdEncoding.DecodeString(w); err == nil && len(w) >= 64 {
			return "***"
		}
	}
	return collect.RedactLine(c)
}
