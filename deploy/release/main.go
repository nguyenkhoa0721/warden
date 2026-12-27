// Command release signs a release directory and verifies one. It uses only the
// standard library, so the machine holding the offline key needs nothing else.
//
//	release keygen DIR                          write release.key and release.pub
//	release sign -key K -version V DIR          write DIR/MANIFEST and DIR/MANIFEST.sig
//	release verify -pub P DIR                   check signature and every listed file
//
// # Signature format
//
// MANIFEST is ASCII with LF line endings:
//
//	warden-release v1
//	version <version>
//	<64 lower case hex SHA-256><two spaces><file name>     one line per file, sorted by name
//
// A version matches [0-9A-Za-z.+~-]{1,64}. A file name matches
// [0-9A-Za-z._-]{1,128}, does not start with a dot and names a file in the same
// directory. MANIFEST is at most 64 KiB.
//
// MANIFEST.sig is the raw 64 byte Ed25519 signature (RFC 8032, no prehash, no
// context) over the exact bytes of MANIFEST. The keys are PEM: PKCS #8 for the
// private key and PKIX for the public key, both readable by openssl:
//
//	openssl pkeyutl -verify -pubin -inkey release.pub -rawin -in MANIFEST -sigfile MANIFEST.sig
//
// A verifier checks the signature first, then the header, then each file it
// intends to use. It refuses a version older than the one installed.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	header       = "warden-release v1"
	manifestName = "MANIFEST"
	sigName      = "MANIFEST.sig"
	maxManifest  = 64 << 10
	maxKeyFile   = 16 << 10
)

var (
	versionPattern = regexp.MustCompile(`^[0-9A-Za-z.+~-]{1,64}$`)
	namePattern    = regexp.MustCompile(`^[0-9A-Za-z_-][0-9A-Za-z._-]{0,127}$`)
	linePattern    = regexp.MustCompile(`^([0-9a-f]{64})  (.+)$`)
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: release keygen|sign|verify")
	}
	flags := flag.NewFlagSet("release "+args[0], flag.ContinueOnError)
	key := flags.String("key", "", "private key file")
	pub := flags.String("pub", "", "public key file")
	version := flags.String("version", "", "release version")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 1 {
		return errors.New("exactly one directory is required")
	}
	dir := flags.Arg(0)
	switch args[0] {
	case "keygen":
		return keygen(dir)
	case "sign":
		return sign(dir, *key, *version)
	case "verify":
		v, n, err := verify(dir, *pub)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "ok: version %s, %d files\n", v, n)
		return err
	}
	return fmt.Errorf("unknown command %q", args[0])
}

// create writes a new file and never replaces one: a lost key cannot be recovered.
func create(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Sync(), f.Close())
}

func keygen(dir string) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := create(filepath.Join(dir, "release.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), 0o600); err != nil {
		return err
	}
	return create(filepath.Join(dir, "release.pub"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o644)
}

func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = fmt.Errorf("%s is too large", path)
	}
	return b, err
}

func pemBytes(path string) ([]byte, error) {
	b, err := readBounded(path, maxKeyFile)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("%s holds no PEM block", path)
	}
	return block.Bytes, nil
}

func fileHash(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func sign(dir, keyPath, version string) error {
	if !versionPattern.MatchString(version) {
		return fmt.Errorf("bad version %q", version)
	}
	der, err := pemBytes(keyPath)
	if err != nil {
		return err
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return fmt.Errorf("parse private key: %w", err)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return errors.New("the key is not an Ed25519 key")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var names []string
	for _, e := range entries {
		if n := e.Name(); n != manifestName && n != sigName {
			if !namePattern.MatchString(n) {
				return fmt.Errorf("file name %q cannot be released", n)
			}
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return errors.New("nothing to sign")
	}
	slices.Sort(names)
	var m bytes.Buffer
	fmt.Fprintf(&m, "%s\nversion %s\n", header, version)
	for _, n := range names {
		sum, err := fileHash(filepath.Join(dir, n))
		if err != nil {
			return err
		}
		fmt.Fprintf(&m, "%s  %s\n", sum, n)
	}
	if m.Len() > maxManifest {
		return errors.New("manifest is too large")
	}
	if err := os.WriteFile(filepath.Join(dir, manifestName), m.Bytes(), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, sigName), ed25519.Sign(key, m.Bytes()), 0o644)
}

// verify checks the signature before it looks at anything the manifest says.
func verify(dir, pubPath string) (version string, files int, err error) {
	der, err := pemBytes(pubPath)
	if err != nil {
		return "", 0, err
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return "", 0, fmt.Errorf("parse public key: %w", err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return "", 0, errors.New("the key is not an Ed25519 key")
	}
	manifest, err := readBounded(filepath.Join(dir, manifestName), maxManifest)
	if err != nil {
		return "", 0, err
	}
	sig, err := readBounded(filepath.Join(dir, sigName), ed25519.SignatureSize)
	if err != nil {
		return "", 0, err
	}
	if !ed25519.Verify(pub, manifest, sig) {
		return "", 0, errors.New("bad signature")
	}
	lines := strings.Split(strings.TrimSuffix(string(manifest), "\n"), "\n")
	if len(lines) < 3 || lines[0] != header {
		return "", 0, errors.New("not a release manifest")
	}
	version, ok = strings.CutPrefix(lines[1], "version ")
	if !ok || !versionPattern.MatchString(version) {
		return "", 0, errors.New("bad version line")
	}
	for _, line := range lines[2:] {
		match := linePattern.FindStringSubmatch(line)
		if match == nil || !namePattern.MatchString(match[2]) {
			return "", 0, fmt.Errorf("bad manifest line %q", line)
		}
		sum, err := fileHash(filepath.Join(dir, match[2]))
		if err != nil {
			return "", 0, err
		}
		if sum != match[1] {
			return "", 0, fmt.Errorf("%s does not match the manifest", match[2])
		}
	}
	return version, len(lines) - 2, nil
}
