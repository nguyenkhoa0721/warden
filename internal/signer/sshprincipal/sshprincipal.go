// Package sshprincipal defines how a terminal certificate is bound to one
// server. The signer, the installer and the agent share it, so it depends on
// nothing but the standard library.
//
// A certificate's only principal is "<server ID>:<user>", and each server's
// sshd accepts, for a user, only the line naming itself. sshd reads the
// principals file as the user logging in, so the directories need mode DirMode
// and the files FileMode, all owned by root.
package sshprincipal

import (
	"errors"
	"io/fs"
	"path"
	"regexp"
)

// Where Warden's sshd files live.
const (
	Dir           = "/etc/ssh/warden"
	CAFile        = Dir + "/ca.pub" // one authorized_keys line per trusted hub CA
	PrincipalsDir = Dir + "/principals"
	FragmentPath  = "/etc/ssh/sshd_config.d/60-warden.conf"

	DirMode  fs.FileMode = 0o755
	FileMode fs.FileMode = 0o644
)

// Fragment is the whole content of FragmentPath. It adds certificate login and
// leaves authorized_keys alone. Only at VERBOSE does sshd log the fingerprint
// of a refused key, which is how use of a trap key is recognised.
const Fragment = "# Managed by Warden.\n" +
	"TrustedUserCAKeys " + CAFile + "\n" +
	"AuthorizedPrincipalsFile " + PrincipalsDir + "/%u\n" +
	"LogLevel VERBOSE\n"

var (
	serverPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	userPattern   = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// Principal is the certificate principal for user on one server. Neither part
// can contain the separator, so no two pairs share a principal.
func Principal(serverID, user string) (string, error) {
	if !serverPattern.MatchString(serverID) || !userPattern.MatchString(user) {
		return "", errors.New("sshprincipal: invalid server ID or user name")
	}
	return serverID + ":" + user, nil
}

// File returns the principals file of user on a server and its whole content.
func File(serverID, user string) (name string, content []byte, err error) {
	p, err := Principal(serverID, user)
	if err != nil {
		return "", nil, err
	}
	return path.Join(PrincipalsDir, user), []byte(p + "\n"), nil
}
