package detect

import (
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	keyUser        = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	keyFingerprint = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
	jobHash        = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

const maxJobPath = 512

// ValidSSHKey reports whether a key can be named to the agent for removal.
func ValidSSHKey(user, fingerprint string) bool {
	return keyUser.MatchString(user) && keyFingerprint.MatchString(fingerprint)
}

// ValidJob reports whether a job file can be named to the agent for removal: a
// clean absolute path, safe to show, and the hash of its content.
func ValidJob(file, sha256 string) bool {
	return len(file) <= maxJobPath && utf8.ValidString(file) && path.IsAbs(file) && path.Clean(file) == file && file != "/" &&
		strings.IndexFunc(file, func(r rune) bool { return !unicode.IsGraphic(r) }) < 0 && jobHash.MatchString(sha256)
}
