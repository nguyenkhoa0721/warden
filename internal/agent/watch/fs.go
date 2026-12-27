package watch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
)

// MaxHashBytes is the largest file that is hashed. Larger ones are tracked by
// size and modification time.
const MaxHashBytes = 256 << 20

// FS is the server's filesystem below a root. Paths are absolute as seen on the
// server. Symlinks cannot lead outside the root.
type FS struct {
	dir  string
	root *os.Root
}

// OpenFS opens the filesystem rooted at dir, "/" on a real server.
func OpenFS(dir string) (*FS, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open filesystem root: %w", err)
	}
	return &FS{dir: dir, root: r}, nil
}

// Close releases the root.
func (f *FS) Close() error { return f.root.Close() }

// Host returns the path to give the kernel for p.
func (f *FS) Host(p string) string { return filepath.Join(f.dir, p) }

// Root exposes the confined root for operations FS does not wrap.
func (f *FS) Root() *os.Root { return f.root }

// Rel turns a server path into the name os.Root expects.
func Rel(p string) string {
	p = strings.TrimPrefix(path.Clean("/"+p), "/")
	if p == "" {
		return "."
	}
	return p
}

// Lstat describes p without following a final symlink.
func (f *FS) Lstat(p string) (fs.FileInfo, error) { return f.root.Lstat(Rel(p)) }

// Stat describes what p leads to.
func (f *FS) Stat(p string) (fs.FileInfo, error) { return f.root.Stat(Rel(p)) }

// Readlink returns the target of the symlink p.
func (f *FS) Readlink(p string) (string, error) { return f.root.Readlink(Rel(p)) }

// open opens a regular file and refuses anything else, including a file that
// was swapped for a FIFO or a symlink after it was looked at.
func (f *FS) open(p string) (*os.File, fs.FileInfo, error) {
	before, err := f.Lstat(p)
	if err != nil {
		return nil, nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("open %s: not a regular file", p)
	}
	file, err := f.root.OpenFile(Rel(p), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	after, err := file.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) {
		file.Close()
		return nil, nil, fmt.Errorf("open %s: file changed while opening", p)
	}
	return file, after, nil
}

// Read returns at most limit bytes of the regular file p.
func (f *FS) Read(p string, limit int64) ([]byte, error) {
	file, _, err := f.open(p)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, limit))
}

// ReadProc reads a kernel file, which reports no size and may vanish.
func (f *FS) ReadProc(p string, limit int64) ([]byte, error) {
	file, err := f.root.OpenFile(Rel(p), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var b bytes.Buffer
	_, err = io.Copy(&b, io.LimitReader(file, limit))
	return b.Bytes(), err
}

// List returns at most limit entries of the directory p.
func (f *FS) List(p string, limit int) ([]fs.DirEntry, error) {
	info, err := f.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("list %s: not a directory", p)
	}
	d, err := f.root.OpenFile(Rel(p), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	entries, err := d.ReadDir(limit)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return entries, err
}

// File types recorded in a FileState.
const (
	TypeFile    = "file"
	TypeSymlink = "symlink"
	TypeOther   = "other"
)

// FileState is what is remembered about a path. It never holds contents.
type FileState struct {
	Type   string `json:"t"`
	SHA256 string `json:"h,omitempty"`
	Target string `json:"l,omitempty"`
	// Size, the times and the inode stand in for the hash of a file too large
	// to hash.
	Size  int64    `json:"s,omitempty"`
	MTime int64    `json:"m,omitempty"`
	CTime int64    `json:"c,omitempty"`
	Inode uint64   `json:"i,omitempty"`
	Mode  uint32   `json:"p"`
	UID   uint32   `json:"u"`
	GID   uint32   `json:"g"`
	Keys  []string `json:"k,omitempty"` // authorized_keys fingerprints
}

// Encode renders the state as a baseline value.
func (s FileState) Encode() string {
	b, _ := json.Marshal(s) // cannot fail for these field types
	return string(b)
}

// DecodeFileState parses a baseline value.
func DecodeFileState(v string) (FileState, error) {
	var s FileState
	err := json.Unmarshal([]byte(v), &s)
	return s, err
}

// State describes p, hashing it if it is a regular file.
func (f *FS) State(ctx context.Context, p string) (FileState, error) {
	return f.StateLimit(ctx, p, MaxHashBytes)
}

// StateLimit is State for files that someone untrusted may have made huge:
// above limit bytes the file is tracked by its metadata.
func (f *FS) StateLimit(ctx context.Context, p string, limit int64) (FileState, error) {
	info, err := f.Lstat(p)
	if err != nil {
		return FileState{}, err
	}
	s := FileState{Type: TypeOther, Mode: unixMode(info.Mode())}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		s.UID, s.GID = st.Uid, st.Gid
	}
	switch {
	case info.Mode()&fs.ModeSymlink != 0:
		s.Type = TypeSymlink
		if s.Target, err = f.Readlink(p); err != nil {
			return FileState{}, err
		}
	case info.Mode().IsRegular():
		s.Type = TypeFile
		if info.Size() > limit {
			s.Size, s.MTime = info.Size(), info.ModTime().UnixNano()
			// ctime cannot be set back, unlike mtime.
			if st, ok := info.Sys().(*syscall.Stat_t); ok {
				s.CTime, s.Inode = ctime(st), uint64(st.Ino)
			}
			return s, nil
		}
		file, _, err := f.open(p)
		if err != nil {
			return FileState{}, err
		}
		defer file.Close()
		h := sha256.New()
		if _, err := io.Copy(h, io.LimitReader(ctxReader{ctx, file}, limit)); err != nil {
			return FileState{}, fmt.Errorf("hash %s: %w", p, err)
		}
		s.SHA256 = hex.EncodeToString(h.Sum(nil))
	}
	return s, nil
}

func unixMode(m fs.FileMode) uint32 {
	u := uint32(m.Perm())
	if m&fs.ModeSetuid != 0 {
		u |= 0o4000
	}
	if m&fs.ModeSetgid != 0 {
		u |= 0o2000
	}
	if m&fs.ModeSticky != 0 {
		u |= 0o1000
	}
	return u
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
