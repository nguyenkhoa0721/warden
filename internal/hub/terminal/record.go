package terminal

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"

	"warden/internal/hub/auth"
)

// Cipher seals recordings; *store.Cipher satisfies it.
type Cipher interface {
	Seal(table, column, rowID string, plaintext []byte) ([]byte, error)
	Open(table, column, rowID string, sealed []byte) ([]byte, error)
}

// Recorder keeps encrypted copies of what terminals printed. What a person
// types is not kept, so that passwords are not.
type Recorder struct {
	Dir    string // created with mode 0700
	Cipher Cipher
	// MaxSession and MaxTotal bound one recording and all of them; 8 MiB and
	// 256 MiB when zero. The oldest recordings make room.
	MaxSession int64
	MaxTotal   int64
}

const (
	recordTable = "terminal_recording"
	recordExt   = ".rec"
)

func (r *Recorder) limits() (session, total int64) {
	session, total = r.MaxSession, r.MaxTotal
	if session <= 0 {
		session = 8 << 20
	}
	if total <= 0 {
		total = 256 << 20
	}
	return session, max(total, session)
}

// Recording is one session being written.
type Recording struct {
	cipher Cipher
	file   *os.File
	id     string
	room   int64
	n      int
}

// Path is the file's place.
func (r *Recording) Path() string { return r.file.Name() }

// Close finishes the file.
func (r *Recording) Close() error { return r.file.Close() }

// Start creates the recording of a session.
func (r *Recorder) Start(id string) (*Recording, error) {
	if id == "" || id != filepath.Base(id) || id[0] == '.' {
		return nil, errors.New("terminal: unusable session ID")
	}
	if err := os.MkdirAll(r.Dir, 0o700); err != nil {
		return nil, err
	}
	session, total := r.limits()
	if err := r.makeRoom(total - session); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(r.Dir, id+recordExt), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &Recording{cipher: r.Cipher, file: f, id: id, room: session}, nil
}

// Write seals one piece. Past the bound, output is dropped, not refused: a full
// recording must not end the session.
func (r *Recording) Write(p []byte) (int, error) {
	if r.room <= 0 || len(p) == 0 {
		return len(p), nil
	}
	sealed, err := r.cipher.Seal(recordTable, "chunk", r.id+":"+strconv.Itoa(r.n), p)
	if err != nil {
		return 0, fmt.Errorf("seal recording: %w", err)
	}
	framed := binary.BigEndian.AppendUint32(nil, uint32(len(sealed)))
	framed = append(framed, sealed...)
	if int64(len(framed)) > r.room {
		r.room = 0
		return len(p), nil
	}
	if _, err := r.file.Write(framed); err != nil {
		return 0, fmt.Errorf("write recording: %w", err)
	}
	r.room -= int64(len(framed))
	r.n++
	return len(p), nil
}

// makeRoom removes the oldest recordings until at most keep bytes remain.
func (r *Recorder) makeRoom(keep int64) error {
	entries, err := os.ReadDir(r.Dir)
	if err != nil {
		return err
	}
	var files []fs.FileInfo
	var used int64
	for _, e := range entries {
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() && filepath.Ext(e.Name()) == recordExt {
			files = append(files, info)
			used += info.Size()
		}
	}
	slices.SortFunc(files, func(a, b fs.FileInfo) int { return a.ModTime().Compare(b.ModTime()) })
	for _, f := range files {
		if used <= keep {
			break
		}
		if err := os.Remove(filepath.Join(r.Dir, f.Name())); err != nil {
			return err
		}
		used -= f.Size()
	}
	return nil
}

// Read returns a recording to an owner, and to nobody else.
func (r *Recorder) Read(role auth.Role, id string) ([]byte, error) {
	if !role.Allows(auth.RoleOwner) {
		return nil, errors.New("terminal: only an owner may read recordings")
	}
	if id == "" || id != filepath.Base(id) {
		return nil, fs.ErrNotExist
	}
	session, _ := r.limits()
	f, err := os.Open(filepath.Join(r.Dir, id+recordExt))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, session+1))
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	for n := 0; len(data) >= 4; n++ {
		size := int(binary.BigEndian.Uint32(data))
		if size > len(data)-4 {
			break
		}
		plain, err := r.Cipher.Open(recordTable, "chunk", id+":"+strconv.Itoa(n), data[4:4+size])
		if err != nil {
			return nil, fmt.Errorf("open recording: %w", err)
		}
		out.Write(plain)
		data = data[4+size:]
	}
	return out.Bytes(), nil
}
