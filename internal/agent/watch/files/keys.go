package files

import (
	"bytes"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

const maxKeys = 256

// Fingerprints returns the SHA-256 fingerprints of the keys in an
// authorized_keys file, sorted.
func Fingerprints(content []byte) []string {
	var out []string
	for _, line := range bytes.Split(content, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' || len(line) > 16<<10 {
			continue
		}
		key, _, _, _, err := ssh.ParseAuthorizedKey(line)
		if err != nil {
			continue
		}
		out = append(out, ssh.FingerprintSHA256(key))
		if len(out) == maxKeys {
			break
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func isKeyFile(p string) bool {
	return strings.HasSuffix(p, "/.ssh/authorized_keys") || strings.HasSuffix(p, "/.ssh/authorized_keys2")
}
