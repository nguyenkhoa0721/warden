package remediate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"warden/internal/agent/safefs"
)

const (
	maxKeyFile = 1 << 20
	// Accounts looked at for another way in.
	maxKeyAccounts = 1000
)

// harmless are the options that leave a key able to give a shell from anywhere.
var harmless = map[string]bool{
	"agent-forwarding": true, "no-agent-forwarding": true, "port-forwarding": true, "no-port-forwarding": true,
	"pty": true, "user-rc": true, "no-user-rc": true, "x11-forwarding": true, "no-x11-forwarding": true,
}

var (
	userName    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\$?$`)
	fingerprint = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
)

// RemovedKeys is what was taken out of one file.
type RemovedKeys struct {
	Path  string `json:"path"`
	Lines int    `json:"lines"`
}

// KeyReport says what RemoveSSHKey did.
type KeyReport struct {
	User        string        `json:"user"`
	Fingerprint string        `json:"fingerprint"`
	Removed     []RemovedKeys `json:"removed"`
	// Kept is the directory on the server holding the removed lines.
	Kept string `json:"kept"`
}

type keyFile struct {
	name     string
	info     safefs.Info
	rest     []byte // the file without the key, every other byte unchanged
	removed  []byte
	lines    int
	gone     usage // of the removed lines
	left     usage // of what stays
	original []byte
}

type usage struct{ keys, logins int }

// classify reads one line of authorized_keys. A login is a key that by itself
// gives a shell from anywhere: with any other option, such as from= or
// command=, it is not counted on. Lines of any length are read, as sshd does.
func classify(line []byte) (fp string, login, ok bool) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] == '#' {
		return "", false, false
	}
	key, _, options, _, err := ssh.ParseAuthorizedKey(line)
	if err != nil {
		return "", false, false
	}
	login = !slices.ContainsFunc(options, func(o string) bool { return !harmless[strings.ToLower(o)] })
	return ssh.FingerprintSHA256(key), login, true
}

func (f *keyFile) split(target string) {
	for rest := f.original; len(rest) > 0; {
		line := rest
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			line = rest[:i+1]
		}
		rest = rest[len(line):]
		fp, login, ok := classify(line)
		count := &f.left
		if ok && fp == target {
			count = &f.gone
			f.removed = append(f.removed, line...)
			if line[len(line)-1] != '\n' {
				f.removed = append(f.removed, '\n')
			}
			f.lines++
		} else {
			f.rest = append(f.rest, line...)
		}
		if ok {
			count.keys++
			if login {
				count.logins++
			}
		}
	}
}

// loginElsewhere reports another account, with a shell, that has a key to log
// in with. What cannot be read safely is not counted on.
func (r *Remediator) loginElsewhere(users []account, except, target string) bool {
	looked := 0
	for _, u := range users {
		if u.name == except || !usableHome(u.home) ||
			strings.HasSuffix(u.shell, "/nologin") || strings.HasSuffix(u.shell, "/false") {
			continue
		}
		if looked++; looked > maxKeyAccounts {
			break
		}
		dir, err := safefs.Open(r.opt.Root, path.Join(u.home, ".ssh"))
		if err != nil {
			continue
		}
		data, info, err := dir.Read("authorized_keys", maxKeyFile)
		_ = dir.Close()
		if err != nil || uint64(info.UID) != u.uid && info.UID != 0 && info.UID != uint32(os.Geteuid()) {
			continue
		}
		f := &keyFile{original: data}
		f.split(target)
		if f.left.logins > 0 {
			return true
		}
	}
	return false
}

// RemoveSSHKey takes the key with this fingerprint out of the user's
// authorized_keys and authorized_keys2. It refuses to leave an account with
// user ID 0, or the whole server, without a key to log in with.
func (r *Remediator) RemoveSSHKey(_ context.Context, user, target string) (KeyReport, error) {
	report := KeyReport{User: user, Fingerprint: target}
	if !userName.MatchString(user) || !fingerprint.MatchString(target) {
		return report, refuse("not a user name and a SHA256 fingerprint")
	}
	r.files.Lock()
	defer r.files.Unlock()

	users, err := r.accounts()
	if err != nil {
		return report, err
	}
	var found []account
	for _, u := range users {
		if u.name == user {
			found = append(found, u)
		}
	}
	if len(found) != 1 {
		return report, refuse("the user is not listed exactly once in /etc/passwd")
	}
	who := found[0]
	if !usableHome(who.home) {
		return report, refuse("the user has no home directory of its own")
	}
	sshDir := path.Join(who.home, ".ssh")
	dir, err := safefs.Open(r.opt.Root, sshDir)
	if errors.Is(err, fs.ErrNotExist) {
		return report, refuse("the user has no such key")
	}
	if err != nil {
		return report, refuse("the .ssh directory cannot be opened without following links: %v", err)
	}
	defer dir.Close()

	var files []*keyFile
	for _, name := range []string{"authorized_keys", "authorized_keys2"} {
		data, info, err := dir.Read(name, maxKeyFile)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			return report, refuse("%s cannot be read safely: %v", name, err)
		case info.Links != 1:
			return report, refuse("%s has more than one name", name)
		case uint64(info.UID) != who.uid && info.UID != 0 && info.UID != uint32(os.Geteuid()):
			return report, refuse("%s belongs to another user", name)
		}
		f := &keyFile{name: name, info: info, original: data}
		f.split(target)
		files = append(files, f)
	}
	var gone, left usage
	var primaryEmptied bool
	for _, f := range files {
		gone.keys += f.gone.keys
		gone.logins += f.gone.logins
		left.keys += f.left.keys
		left.logins += f.left.logins
		if f.name == "authorized_keys" && f.gone.logins > 0 && f.left.logins == 0 {
			// sshd may not read authorized_keys2 at all, so what is there
			// does not count.
			primaryEmptied = true
		}
	}
	if gone.keys == 0 {
		return report, refuse("the user has no such key")
	}
	if who.uid == 0 && (left.keys == 0 || primaryEmptied || gone.logins > 0 && left.logins == 0) {
		return report, refuse("this is the last key root can log in with")
	}
	if gone.logins > 0 && left.logins == 0 && !r.loginElsewhere(users, user, target) {
		return report, refuse("this is the last key anyone can log in to this server with")
	}
	for _, f := range files {
		if f.lines == 0 {
			continue
		}
		if err := dir.Writable(); err != nil {
			return report, hint(fmt.Errorf("change %s: %w", sshDir, err))
		}
	}

	kept, err := r.keep("removed-keys")
	if err != nil {
		return report, err
	}
	report.Kept = kept
	for _, f := range files {
		if f.lines == 0 {
			continue
		}
		p := path.Join(sshDir, f.name)
		meta, err := json.Marshal(map[string]any{
			"user": user, "path": p, "fingerprint": target, "removed_at": r.opt.Now().UTC(),
		})
		if err != nil {
			return report, err
		}
		if err := errors.Join(save(kept, f.name, f.removed), save(kept, f.name+".json", meta)); err != nil {
			return report, err
		}
		if r.opt.Own != nil {
			if err := r.opt.Own.Wrote(p, f.rest, f.info.Mode&0o777); err != nil {
				r.opt.Log.Warn("change not announced", "error", err)
			}
		}
		if err := dir.Replace(f.name, f.rest, f.info); err != nil {
			return report, hint(fmt.Errorf("change %s after %d file(s): %w", p, len(report.Removed), err))
		}
		report.Removed = append(report.Removed, RemovedKeys{Path: p, Lines: f.lines})
	}
	r.opt.Log.Info("ssh key removed", "user", user, "fingerprint", target)
	return report, nil
}
