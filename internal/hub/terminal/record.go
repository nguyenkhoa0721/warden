package terminal

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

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
	// Now is the clock of the timestamps; time.Now when nil.
	Now func() time.Time
}

// A recording is a file of sealed pieces, each with its length before it. In a
// timed one a piece starts with what it is and when; the older kind holds only
// output.
const (
	recordTable = "terminal_recording"
	recordExt   = ".trec"
	legacyExt   = ".rec"

	eventOutput = 'o'
	eventResize = 'r'
	// eventHeader is the kind and the milliseconds since the start.
	eventHeader = 1 + 8
)

func isRecording(name string) bool {
	ext := filepath.Ext(name)
	return ext == recordExt || ext == legacyExt
}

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

// Recording is one session being written. It is safe for concurrent use.
type Recording struct {
	cipher Cipher
	file   *os.File
	id     string
	now    func() time.Time
	start  time.Time

	mu   sync.Mutex
	room int64
	n    int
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
	now := r.Now
	if now == nil {
		now = time.Now
	}
	return &Recording{cipher: r.Cipher, file: f, id: id, room: session, now: now, start: now()}, nil
}

// Write seals one piece of output. Past the bound, output is dropped, not
// refused: a full recording must not end the session.
func (r *Recording) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := r.event(eventOutput, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Resize notes the size the terminal has from now on.
func (r *Recording) Resize(cols, rows int) error {
	return r.event(eventResize, fmt.Appendf(nil, "%dx%d", cols, rows))
}

func (r *Recording) event(kind byte, data []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.room <= 0 {
		return nil
	}
	plain := binary.BigEndian.AppendUint64([]byte{kind}, uint64(max(r.now().Sub(r.start), 0)/time.Millisecond))
	sealed, err := r.cipher.Seal(recordTable, "timed", r.id+":"+strconv.Itoa(r.n), append(plain, data...))
	if err != nil {
		return fmt.Errorf("seal recording: %w", err)
	}
	framed := binary.BigEndian.AppendUint32(nil, uint32(len(sealed)))
	framed = append(framed, sealed...)
	if int64(len(framed)) > r.room {
		r.room = 0
		return nil
	}
	if _, err := r.file.Write(framed); err != nil {
		return fmt.Errorf("write recording: %w", err)
	}
	r.room -= int64(len(framed))
	r.n++
	return nil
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
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() && isRecording(e.Name()) {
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

// Sizes returns the bytes each recording on disk takes, by session ID.
func (r *Recorder) Sizes() (map[string]int64, error) {
	out := map[string]int64{}
	entries, err := os.ReadDir(r.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() && isRecording(e.Name()) {
			out[strings.TrimSuffix(e.Name(), filepath.Ext(e.Name()))] = info.Size()
		}
	}
	return out, nil
}

type event struct {
	at   time.Duration
	kind byte
	data []byte
}

// events opens a recording for an owner, and for nobody else. A piece cut
// short, as in a session still running, ends it.
func (r *Recorder) events(role auth.Role, id string) ([]event, error) {
	if !role.Allows(auth.RoleOwner) {
		return nil, errors.New("terminal: only an owner may read recordings")
	}
	if id == "" || id != filepath.Base(id) || id[0] == '.' {
		return nil, fs.ErrNotExist
	}
	session, _ := r.limits()
	timed := true
	f, err := os.Open(filepath.Join(r.Dir, id+recordExt))
	if errors.Is(err, fs.ErrNotExist) {
		timed = false
		f, err = os.Open(filepath.Join(r.Dir, id+legacyExt))
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, session+1))
	if err != nil {
		return nil, err
	}
	column := "chunk"
	if timed {
		column = "timed"
	}
	var out []event
	for n := 0; len(data) >= 4; n++ {
		size := int(binary.BigEndian.Uint32(data))
		if size < 0 || size > len(data)-4 {
			break
		}
		plain, err := r.Cipher.Open(recordTable, column, id+":"+strconv.Itoa(n), data[4:4+size])
		if err != nil {
			return nil, fmt.Errorf("open recording: %w", err)
		}
		data = data[4+size:]
		e := event{kind: eventOutput, data: plain}
		if timed {
			if len(plain) < eventHeader {
				return nil, errors.New("terminal: unreadable recording")
			}
			e = event{at: time.Duration(binary.BigEndian.Uint64(plain[1:])) * time.Millisecond,
				kind: plain[0], data: plain[eventHeader:]}
		}
		out = append(out, e)
	}
	return out, nil
}

// Read returns what a recorded terminal printed.
func (r *Recorder) Read(role auth.Role, id string) ([]byte, error) {
	list, err := r.events(role, id)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	for _, e := range list {
		if e.kind == eventOutput {
			out.Write(e.data)
		}
	}
	return out.Bytes(), nil
}

// The size of a terminal before the browser says otherwise, as it is opened.
const (
	firstCols = 80
	firstRows = 24
)

// Cast returns a recording as asciicast v2: a header line and one event a
// line. startedAt is when the session began.
func (r *Recorder) Cast(role auth.Role, id string, startedAt time.Time) ([]byte, error) {
	list, err := r.events(role, id)
	if err != nil {
		return nil, err
	}
	// The browser sends its size first; that one belongs in the header.
	cols, rows := firstCols, firstRows
	for _, e := range list {
		if e.kind == eventResize {
			fmt.Sscanf(string(e.data), "%dx%d", &cols, &rows)
			break
		}
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(map[string]any{"version": 2, "width": cols, "height": rows, "timestamp": startedAt.Unix()}); err != nil {
		return nil, err
	}
	var at time.Duration
	// The bytes of a character that the next piece completes.
	var rest []byte
	line := func(kind, text string) error {
		return enc.Encode([]any{at.Seconds(), kind, text})
	}
	for _, e := range list {
		at = max(at, e.at)
		switch e.kind {
		case eventResize:
			err = line("r", string(e.data))
		case eventOutput:
			text := append(rest, e.data...)
			whole := completeRunes(text)
			rest = bytes.Clone(text[whole:])
			if whole > 0 {
				// The encoder replaces what is not UTF-8.
				err = line("o", string(text[:whole]))
			}
		}
		if err != nil {
			return nil, err
		}
	}
	if len(rest) > 0 {
		if err := line("o", string(rest)); err != nil {
			return nil, err
		}
	}
	return out.Bytes(), nil
}

// completeRunes is how much of p does not end in the middle of a character.
func completeRunes(p []byte) int {
	for i := len(p) - 1; i >= 0 && i >= len(p)-utf8.UTFMax; i-- {
		if utf8.RuneStart(p[i]) {
			if utf8.FullRune(p[i:]) {
				break
			}
			return i
		}
	}
	return len(p)
}
