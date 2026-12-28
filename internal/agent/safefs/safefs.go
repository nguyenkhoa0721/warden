// Package safefs works inside directories that somebody other than root may
// control: every component of a path is opened by itself and no symlink is ever
// followed, so whoever owns a directory on the way cannot send root elsewhere.
package safefs

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	"golang.org/x/sys/unix"
)

var (
	// ErrNotRegular means the name is a symlink, a device or anything else that
	// is not a plain file.
	ErrNotRegular = errors.New("not a regular file")
	// ErrTooLarge means a file is bigger than the caller is willing to read.
	ErrTooLarge = errors.New("file too large")
	// ErrChanged means a file is no longer the one that was looked at.
	ErrChanged = errors.New("file changed meanwhile")
)

// Info is what is known about an entry without following it.
type Info struct {
	Mode     uint32 // permission, setuid, setgid and sticky bits
	UID, GID uint32
	Links    uint64
	Size     int64
	type_    uint32
	dev, ino uint64
	mtime    unix.Timespec
	ctime    unix.Timespec
}

// Regular reports a plain file.
func (i Info) Regular() bool { return i.type_ == unix.S_IFREG }

// Symlink reports a symbolic link.
func (i Info) Symlink() bool { return i.type_ == unix.S_IFLNK }

// Same reports that two looks found the same, unchanged file.
func (i Info) Same(o Info) bool {
	return i.dev == o.dev && i.ino == o.ino && i.type_ == o.type_ && i.Size == o.Size &&
		i.mtime == o.mtime && i.ctime == o.ctime
}

func info(st *unix.Stat_t) Info {
	return Info{
		Mode: uint32(st.Mode) & 0o7777, type_: uint32(st.Mode) & unix.S_IFMT,
		UID: st.Uid, GID: st.Gid, Links: uint64(st.Nlink), Size: st.Size,
		dev: uint64(st.Dev), ino: uint64(st.Ino), mtime: st.Mtim, ctime: st.Ctim,
	}
}

// Dir is an open directory.
type Dir struct{ fd int }

// Open opens the directory p, an absolute path as seen below root. root itself
// is trusted; no component of p may be a symlink.
func Open(root, p string) (*Dir, error) {
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC
	fd, err := unix.Open(root, flags, 0)
	if err != nil {
		return nil, fmt.Errorf("open root: %w", err)
	}
	for _, part := range strings.Split(path.Clean("/"+p), "/") {
		if part == "" {
			continue
		}
		next, err := unix.Openat(fd, part, flags|unix.O_NOFOLLOW, 0)
		unix.Close(fd)
		if err != nil {
			return nil, fmt.Errorf("open directory without following links: %w", err)
		}
		fd = next
	}
	return &Dir{fd}, nil
}

// Close releases the directory.
func (d *Dir) Close() error { return unix.Close(d.fd) }

func single(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return fmt.Errorf("invalid file name")
	}
	return nil
}

// Lstat describes name without following it.
func (d *Dir) Lstat(name string) (Info, error) {
	if err := single(name); err != nil {
		return Info{}, err
	}
	var st unix.Stat_t
	if err := unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return Info{}, err
	}
	return info(&st), nil
}

// Readlink returns the target of the symlink name.
func (d *Dir) Readlink(name string) (string, error) {
	if err := single(name); err != nil {
		return "", err
	}
	buf := make([]byte, 4097)
	n, err := unix.Readlinkat(d.fd, name, buf)
	if err != nil {
		return "", err
	}
	if n == len(buf) {
		return "", ErrTooLarge
	}
	return string(buf[:n]), nil
}

// Read returns the content of the regular file name, of at most limit bytes.
func (d *Dir) Read(name string, limit int64) ([]byte, Info, error) {
	if err := single(name); err != nil {
		return nil, Info{}, err
	}
	// Looked at first: opening a device can have effects of its own.
	before, err := d.Lstat(name)
	if err != nil {
		return nil, Info{}, err
	}
	if !before.Regular() {
		return nil, before, ErrNotRegular
	}
	fd, err := unix.Openat(d.fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, before, err
	}
	f := os.NewFile(uintptr(fd), "safefs")
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, before, err
	}
	after := info(&st)
	if !after.Regular() || after.dev != before.dev || after.ino != before.ino {
		return nil, after, ErrChanged
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, after, err
	}
	if int64(len(data)) > limit {
		return nil, after, ErrTooLarge
	}
	return data, after, nil
}

// Writable reports why entries of the directory cannot be changed, such as a
// read-only mount.
func (d *Dir) Writable() error { return unix.Faccessat(d.fd, ".", unix.W_OK, unix.AT_EACCESS) }

// Replace puts data in the place of name, which must still be what was is. The
// new file has the owner and mode of the old one and appears all at once.
func (d *Dir) Replace(name string, data []byte, was Info) error {
	if err := single(name); err != nil {
		return err
	}
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		return err
	}
	tmp := ".warden-" + hex.EncodeToString(random[:])
	fd, err := unix.Openat(d.fd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}
	f := os.NewFile(uintptr(fd), "safefs")
	defer func() { _ = unix.Unlinkat(d.fd, tmp, 0) }() // fails once renamed
	_, err = f.Write(data)
	// The mode first: once the file is given away, root without CAP_FOWNER may
	// no longer change it.
	if err == nil {
		err = unix.Fchmod(fd, was.Mode&0o777)
	}
	if err == nil {
		err = unix.Fchown(fd, int(was.UID), int(was.GID))
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return fmt.Errorf("write temporary file: %w", err)
	}
	now, err := d.Lstat(name)
	if err != nil {
		return err
	}
	if !now.Same(was) {
		return ErrChanged
	}
	if err := unix.Renameat(d.fd, tmp, d.fd, name); err != nil {
		return fmt.Errorf("replace file: %w", err)
	}
	return unix.Fsync(d.fd)
}

// Remove unlinks name, a file or a symlink.
func (d *Dir) Remove(name string) error {
	if err := single(name); err != nil {
		return err
	}
	return unix.Unlinkat(d.fd, name, 0)
}
