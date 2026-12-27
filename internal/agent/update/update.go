// Package update replaces the agent binary with a signed release and puts the
// previous one back if the new one does not reach the hub.
//
// The way back must not depend on the new binary. Before switching, the old
// binary is copied aside and a transient systemd timer is armed that runs that
// copy. The timer fires whether the new agent crashes, hangs or runs without
// connecting. A timer does not survive a reboot, so the unit's ExecStartPre
// runs the same check, which also counts starts to end a crash loop early.
// Both act on a small state file written before anything is replaced.
package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	// Window is how long a new version has to reach the hub.
	Window    = 2 * time.Minute
	maxStarts = 3

	maxBinary   = 200 << 20
	maxManifest = 64 << 10
	header      = "warden-release v1"
	stagedName  = ".warden-update"
	prevSuffix  = ".prev"
)

// releaseKey is the base64 body of the release public key, set at link time:
// -X warden/internal/agent/update.releaseKey=...
var releaseKey string

var (
	versionPattern = regexp.MustCompile(`^[0-9A-Za-z.+~-]{1,64}$`)
	linePattern    = regexp.MustCompile(`^([0-9a-f]{64})  ([0-9A-Za-z_-][0-9A-Za-z._-]{0,127})$`)
)

// Refusals.
var (
	ErrNoKey     = errors.New("no release key: updates are disabled")
	ErrNotNewer  = errors.New("the version is not newer than the installed one")
	ErrSignature = errors.New("the release signature is wrong")
	ErrMismatch  = errors.New("the file does not match the signed release")
	ErrPending   = errors.New("an update is already in progress")
)

// Request is what an approved command asks for.
type Request struct {
	CommandID string
	Version   string
	URL       string // of the agent binary; MANIFEST sits beside it
	SHA256    []byte
	Signature []byte // Ed25519 over the bytes of MANIFEST
}

// Status is how far an update has come.
type Status string

// Statuses of an update.
const (
	Pending    Status = "pending"
	Confirmed  Status = "confirmed"
	RolledBack Status = "rolled_back"
)

// State is what the old and the new binary tell each other. The zero value
// means no update.
type State struct {
	CommandID string    `json:"command_id,omitempty"`
	From      string    `json:"from,omitempty"`
	To        string    `json:"to,omitempty"`
	Status    Status    `json:"status,omitempty"`
	Deadline  time.Time `json:"deadline,omitzero"`
	Starts    int       `json:"starts,omitempty"`
	Files     []string  `json:"files,omitempty"` // replaced, each with a .prev
}

// Decide reports whether an update has to be undone now.
func Decide(s State, now time.Time) bool {
	return s.Status == Pending && (!now.Before(s.Deadline) || s.Starts > maxStarts)
}

// GuardUnit is the transient timer and service, without suffix, that
// SystemdTimer creates.
const GuardUnit = "warden-agent-update-guard"

// Timer runs the rollback check later, whatever happens to this process.
type Timer interface {
	Arm(ctx context.Context, after time.Duration, program string, args ...string) error
	Disarm(ctx context.Context) error
}

// Options configure an Updater.
type Options struct {
	StateDir string
	Binary   string // the agent, for example /usr/local/bin/warden-agent
	FwBinary string // warden-fw, replaced too when the release has it
	Arch     string // GOARCH of this machine
	Current  string // running version
	Key      ed25519.PublicKey
	// Fetch opens a URL on the hub. It must refuse any other origin.
	Fetch func(ctx context.Context, url string) (io.ReadCloser, error)
	// Probe asks a staged binary for its version.
	Probe func(ctx context.Context, program string) (string, error)
	Timer Timer
	// Announce tells the file watcher what is about to change; an empty
	// sum means removal.
	Announce func(path, sum string, mode uint32) error
	Now      func() time.Time
}

// Updater performs and settles updates.
type Updater struct{ opt Options }

// New returns an Updater.
func New(opt Options) *Updater {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Announce == nil {
		opt.Announce = func(string, string, uint32) error { return nil }
	}
	return &Updater{opt: opt}
}

// PublicKey returns the key releases are signed with: the one built in, else
// the PEM body in file.
func PublicKey(file string) (ed25519.PublicKey, error) {
	body := releaseKey
	if body == "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, ErrNoKey
		}
		for _, line := range strings.Fields(string(b)) {
			if !strings.HasPrefix(line, "-") && line != "BEGIN" && line != "END" && line != "PUBLIC" && line != "KEY-----" {
				body += line
			}
		}
	}
	der, err := base64.StdEncoding.DecodeString(body)
	// A PKIX Ed25519 key is a fixed 12 byte prefix and the key itself.
	const prefix = "\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00"
	if err != nil || len(der) != len(prefix)+ed25519.PublicKeySize || string(der[:len(prefix)]) != prefix {
		return nil, errors.New("the release key is not an Ed25519 public key")
	}
	return ed25519.PublicKey(der[len(prefix):]), nil
}

func (u *Updater) statePath() string { return filepath.Join(u.opt.StateDir, "update.json") }

// State returns the update in progress or just finished.
func (u *Updater) State() (State, error) {
	var s State
	b, err := os.ReadFile(u.statePath())
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}

func (u *Updater) save(s State) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := u.statePath() + ".new"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp, u.statePath()); err != nil {
		return err
	}
	return syncDir(u.opt.StateDir)
}

// Clear forgets a settled update.
func (u *Updater) Clear() error {
	err := os.Remove(u.statePath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// Install verifies the release and switches to it. After it returns nil the
// caller must restart.
func (u *Updater) Install(ctx context.Context, req Request) (err error) {
	o := u.opt
	if len(o.Key) != ed25519.PublicKeySize {
		return ErrNoKey
	}
	if !versionPattern.MatchString(req.Version) || len(req.SHA256) != sha256.Size {
		return errors.New("malformed update request")
	}
	if o.Current != "dev" && Compare(req.Version, o.Current) <= 0 {
		return ErrNotNewer
	}
	if st, err := u.State(); err != nil || st.Status == Pending {
		return errors.Join(ErrPending, err)
	}
	link, err := url.Parse(req.URL)
	if err != nil || path.Base(link.Path) != "warden-agent-linux-"+o.Arch {
		return errors.New("the URL does not name the agent for this machine")
	}
	beside := func(name string) string {
		next := *link
		next.Path, next.RawPath = path.Join(path.Dir(link.Path), name), ""
		return next.String()
	}
	sums, err := u.manifest(ctx, beside("MANIFEST"), req)
	if err != nil {
		return err
	}
	want := hex.EncodeToString(req.SHA256)
	name := path.Base(link.Path)
	if subtle.ConstantTimeCompare([]byte(sums[name]), []byte(want)) != 1 {
		return ErrMismatch
	}

	targets := []struct{ path, url, sum string }{{o.Binary, req.URL, want}}
	if fw := "warden-fw-linux-" + o.Arch; o.FwBinary != "" && sums[fw] != "" {
		if _, err := os.Stat(o.FwBinary); err == nil {
			targets = append(targets, struct{ path, url, sum string }{o.FwBinary, beside(fw), sums[fw]})
		}
	}
	var staged []string
	defer func() {
		for _, s := range staged {
			_ = os.Remove(s)
		}
	}()
	for i, t := range targets {
		tmp := filepath.Join(filepath.Dir(t.path), fmt.Sprintf("%s-%d", stagedName, i))
		staged = append(staged, tmp)
		if err := u.download(ctx, t.url, t.sum, tmp); err != nil {
			return err
		}
	}
	if o.Probe != nil {
		got, err := o.Probe(ctx, staged[0])
		if err != nil {
			return fmt.Errorf("the new binary does not run: %w", err)
		}
		if got != req.Version {
			return fmt.Errorf("%w: it is another version", ErrMismatch)
		}
	}

	st := State{CommandID: req.CommandID, From: o.Current, To: req.Version, Status: Pending, Deadline: o.Now().Add(Window)}
	for _, t := range targets {
		if err := u.copy(t.path, t.path+prevSuffix); err != nil {
			return fmt.Errorf("keep the previous binary: %w", err)
		}
		st.Files = append(st.Files, t.path)
	}
	if err := u.save(st); err != nil {
		return fmt.Errorf("record the update: %w", err)
	}
	// The guard is the copy of the binary that works today.
	if err := o.Timer.Arm(ctx, Window+10*time.Second, o.Binary+prevSuffix, "update-guard", "--state-dir", o.StateDir); err != nil {
		return errors.Join(fmt.Errorf("arm the rollback timer: %w", err), u.Clear())
	}
	for i, t := range targets {
		if err := u.replace(staged[i], t.path, t.sum); err != nil {
			return errors.Join(err, u.restore(st), u.Clear(), o.Timer.Disarm(ctx))
		}
	}
	return nil
}

// manifest fetches the release list and checks the command's signature on it.
func (u *Updater) manifest(ctx context.Context, from string, req Request) (map[string]string, error) {
	body, err := u.opt.Fetch(ctx, from)
	if err != nil {
		return nil, fmt.Errorf("fetch the release manifest: %w", err)
	}
	defer body.Close()
	b, err := io.ReadAll(io.LimitReader(body, maxManifest+1))
	if err != nil || len(b) > maxManifest {
		return nil, errors.New("the release manifest is unreadable or too large")
	}
	if len(req.Signature) != ed25519.SignatureSize || !ed25519.Verify(u.opt.Key, b, req.Signature) {
		return nil, ErrSignature
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(lines) < 3 || lines[0] != header {
		return nil, errors.New("not a release manifest")
	}
	if lines[1] != "version "+req.Version {
		return nil, fmt.Errorf("%w: the manifest is for another version", ErrMismatch)
	}
	sums := map[string]string{}
	for _, line := range lines[2:] {
		m := linePattern.FindStringSubmatch(line)
		if m == nil {
			return nil, errors.New("malformed release manifest")
		}
		sums[m[2]] = m[1]
	}
	return sums, nil
}

// download stores a verified file, executable, at to.
func (u *Updater) download(ctx context.Context, from, sum, to string) error {
	body, err := u.opt.Fetch(ctx, from)
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	defer body.Close()
	// Staged in the state directory first: nothing unverified enters a
	// directory on anyone's PATH.
	tmp, err := os.CreateTemp(u.opt.StateDir, "download-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(body, maxBinary+1))
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	if n > maxBinary {
		return errors.New("the download is too large")
	}
	if hex.EncodeToString(h.Sum(nil)) != sum {
		return ErrMismatch
	}
	if err := u.opt.Announce(to, sum, 0o755); err != nil {
		return err
	}
	if err := u.opt.Announce(to, "", 0); err != nil {
		return err
	}
	return u.copy(tmp.Name(), to)
}

// copy writes an executable copy of from at to.
func (u *Updater) copy(from, to string) error {
	sum, err := fileSum(from)
	if err != nil {
		return err
	}
	if err := u.opt.Announce(to, sum, 0o755); err != nil {
		return err
	}
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	_ = os.Remove(to)
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Chmod(0o755), out.Sync(), out.Close())
}

func (u *Updater) replace(staged, target, sum string) error {
	if err := u.opt.Announce(target, sum, 0o755); err != nil {
		return err
	}
	if err := os.Rename(staged, target); err != nil {
		return fmt.Errorf("switch binaries: %w", err)
	}
	return syncDir(filepath.Dir(target))
}

func (u *Updater) restore(s State) error {
	var errs []error
	for i, target := range s.Files {
		tmp := filepath.Join(filepath.Dir(target), fmt.Sprintf("%s-back-%d", stagedName, i))
		if err := u.copy(target+prevSuffix, tmp); err != nil {
			errs = append(errs, err)
			continue
		}
		sum, err := fileSum(tmp)
		if err == nil {
			err = u.replace(tmp, target, sum)
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Confirm keeps the new version: it reached the hub in time.
func (u *Updater) Confirm(ctx context.Context) error {
	s, err := u.State()
	if err != nil || s.Status != Pending || s.To != u.opt.Current || Decide(s, u.opt.Now()) {
		return err
	}
	s.Status = Confirmed
	if err := u.save(s); err != nil {
		return err
	}
	return u.opt.Timer.Disarm(ctx)
}

// Guard restores the previous version when a pending update has run out of
// time or of starts. starting says the service is about to start.
func (u *Updater) Guard(starting bool) (rolledBack bool, err error) {
	s, err := u.State()
	if err != nil || s.Status != Pending {
		return false, err
	}
	if starting {
		s.Starts++
		if err := u.save(s); err != nil {
			return false, err
		}
	}
	if !Decide(s, u.opt.Now()) {
		return false, nil
	}
	if err := u.restore(s); err != nil {
		return false, fmt.Errorf("restore the previous version: %w", err)
	}
	s.Status = RolledBack
	return true, u.save(s)
}

func fileSum(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxBinary)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
