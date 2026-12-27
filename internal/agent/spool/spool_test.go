package spool

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func open(t testing.TB, dir string, opt Options) *Spool {
	t.Helper()
	if opt.Free == nil {
		opt.Free = func(string) (float64, error) { return 0.5, nil }
	}
	s, err := Open(dir, opt)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func add(t testing.TB, s *Spool, c Class, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if err := s.Append(Record{ID: id, Class: c, Data: []byte("data " + id)}); err != nil {
			t.Fatal(err)
		}
	}
}

func ids(t testing.TB, s *Spool) []string {
	t.Helper()
	recs, err := s.Peek(1000, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range recs {
		if string(r.Data) != "data "+r.ID {
			t.Fatalf("%s holds %q", r.ID, r.Data)
		}
		out = append(out, r.ID)
	}
	return out
}

func equal(t testing.TB, got []string, want string) {
	t.Helper()
	if strings.Join(got, " ") != want {
		t.Fatalf("got %q want %q", strings.Join(got, " "), want)
	}
}

func files(t testing.TB, dir string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, "*"+extension))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestOrderAckRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := open(t, dir, Options{})
	add(t, s, Metrics, "m1")
	add(t, s, Event, "e1", "e2")
	add(t, s, Critical, "c1")
	equal(t, ids(t, s), "c1 e1 e2 m1")
	equal(t, ids(t, s), "c1 e1 e2 m1") // unacknowledged records come again
	add(t, s, Event, "e3")             // appended to a segment already loaded
	if err := s.Ack([]string{"c1", "e1", "unknown"}); err != nil {
		t.Fatal(err)
	}
	equal(t, ids(t, s), "e2 e3 m1")
	for path, mode := range map[string]os.FileMode{dir: 0o700, files(t, dir)[0]: 0o600} {
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != mode {
			t.Errorf("%s: %v %v", path, st.Mode(), err)
		}
	}
	// No Close: as after a crash. The partly acknowledged segment repeats.
	s = open(t, dir, Options{})
	equal(t, ids(t, s), "e1 e2 e3 m1")
	if err := s.Ack([]string{"e1", "e2", "e3", "m1"}); err != nil {
		t.Fatal(err)
	}
	if st := s.Stats(); st.Bytes != 0 || st.Records != 0 || len(files(t, dir)) != 0 {
		t.Fatalf("%+v %v", st, files(t, dir))
	}
	add(t, s, Event, "after")
	equal(t, ids(t, s), "after")
}

func TestDamage(t *testing.T) {
	cases := map[string]struct {
		damage func([]byte) []byte
		want   string
	}{
		"torn tail":        {func(b []byte) []byte { return b[:len(b)-3] }, "a b"},
		"torn header":      {func(b []byte) []byte { return append(b, 0x57, 0x50, 0) }, "a b c"},
		"flipped data":     {func(b []byte) []byte { b[len(b)/2] ^= 1; return b }, "a c"},
		"flipped length":   {func(b []byte) []byte { b[len(b)/3+3] ^= 0x40; return b }, "a c"},
		"garbage in front": {func(b []byte) []byte { return append([]byte("junk\x57\x50junk"), b...) }, "a b c"},
		"zeros":            {func(b []byte) []byte { return make([]byte, len(b)) }, ""},
		"empty":            {func([]byte) []byte { return nil }, ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			s := open(t, dir, Options{})
			add(t, s, Event, "a", "b", "c")
			path := files(t, dir)[0]
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, c.damage(data), 0o600); err != nil {
				t.Fatal(err)
			}
			s = open(t, dir, Options{})
			equal(t, ids(t, s), c.want)
			add(t, s, Event, "d")
			equal(t, ids(t, s), strings.TrimSpace(c.want+" d"))
		})
	}
}

func TestDamageAfterLoad(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, Options{})
	add(t, s, Event, "a", "b")
	equal(t, ids(t, s), "a b")
	if err := os.Truncate(files(t, dir)[0], 5); err != nil {
		t.Fatal(err)
	}
	equal(t, ids(t, s), "")
	if st := s.Stats(); st.Corrupt != 2 || st.Records != 0 || len(files(t, dir)) != 0 {
		t.Fatalf("%+v", st)
	}
}

func TestSegmentRemovedOutside(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, Options{})
	add(t, s, Critical, "c")
	add(t, s, Event, "e")
	for _, f := range files(t, dir) {
		if strings.HasPrefix(filepath.Base(f), "2-") {
			if err := os.Remove(f); err != nil {
				t.Fatal(err)
			}
		}
	}
	equal(t, ids(t, s), "e")
}

func TestDiskLow(t *testing.T) {
	free := 0.04
	s := open(t, t.TempDir(), Options{Free: func(string) (float64, error) { return free, nil }})
	for _, c := range []Class{Metrics, Event} {
		if err := s.Append(Record{ID: "x", Class: c}); !errors.Is(err, ErrDiskLow) {
			t.Fatal(c, err)
		}
	}
	add(t, s, Critical, "c")
	free = 0.06
	add(t, s, Event, "e")
	equal(t, ids(t, s), "c e")
}

func TestBound(t *testing.T) {
	const limit = 4000
	dir := t.TempDir()
	s := open(t, dir, Options{MaxBytes: limit, SegmentBytes: 200})
	fill := func(c Class, prefix string, n int) (last error) {
		for i := range n {
			id := fmt.Sprintf("%s%03d", prefix, i)
			last = s.Append(Record{ID: id, Class: c, Data: []byte("data " + id)})
			var size int64
			for _, f := range files(t, dir) {
				st, err := os.Stat(f)
				if err != nil {
					t.Fatal(err)
				}
				size += st.Size()
			}
			if size > limit {
				t.Fatalf("%d bytes on disk", size)
			}
		}
		return last
	}
	count := func(prefix string) (n int) {
		for _, id := range ids(t, s) {
			if strings.HasPrefix(id, prefix) {
				n++
			}
		}
		return n
	}
	if err := fill(Critical, "c", 20); err != nil {
		t.Fatal(err)
	}
	if err := fill(Metrics, "m", 500); err != nil {
		t.Fatal(err) // metrics make room among themselves
	}
	if count("c") != 20 || count("m") == 0 {
		t.Fatal("metrics displaced critical events")
	}
	if err := fill(Event, "e", 500); err != nil {
		t.Fatal(err)
	}
	if count("c") != 20 || count("m") != 0 {
		t.Fatal("events must take the room of metrics only", count("c"), count("m"))
	}
	// What room events left, metrics may use, but never by displacing one.
	events := count("e")
	if err := fill(Metrics, "n", 500); err != nil && !errors.Is(err, ErrFull) {
		t.Fatal(err)
	}
	if count("e") != events || count("c") != 20 {
		t.Fatal("metrics displaced events")
	}
	if s.Stats().Dropped == 0 {
		t.Fatal("drops not counted")
	}
}

func TestInvalid(t *testing.T) {
	s := open(t, t.TempDir(), Options{})
	for _, r := range []Record{
		{Class: Event}, {ID: strings.Repeat("a", maxIDBytes+1)}, {ID: "a", Class: classes},
		{ID: "a", Data: make([]byte, MaxRecordBytes+1)},
	} {
		if err := s.Append(r); !errors.Is(err, ErrInvalid) {
			t.Error(err)
		}
	}
	if err := s.Append(Record{ID: "nodata", Class: Event}); err != nil {
		t.Fatal(err)
	}
	if r, err := s.Peek(1, 0); err != nil || len(r) != 1 || len(r[0].Data) != 0 {
		t.Fatal(r, err)
	}
	s.Close()
	if err := s.Append(Record{ID: "a"}); !errors.Is(err, ErrClosed) {
		t.Error(err)
	}
}

func TestPeekLimits(t *testing.T) {
	s := open(t, t.TempDir(), Options{})
	add(t, s, Event, "a", "b", "c")
	for _, c := range []struct{ records, bytes, want int }{{2, 1000, 2}, {10, 1, 1}, {10, 12, 2}, {0, 100, 0}} {
		if r, _ := s.Peek(c.records, c.bytes); len(r) != c.want {
			t.Error(c, len(r))
		}
	}
}

func TestConcurrent(t *testing.T) {
	s := open(t, t.TempDir(), Options{SegmentBytes: 500})
	const writers, each = 4, 100
	var wg sync.WaitGroup
	for w := range writers {
		wg.Go(func() {
			for i := range each {
				id := fmt.Sprintf("%d-%d", w, i)
				if err := s.Append(Record{ID: id, Class: Class(i % int(classes)), Data: []byte("data " + id)}); err != nil {
					t.Error(err)
				}
			}
		})
	}
	seen := map[string]bool{}
	for len(seen) < writers*each && !t.Failed() {
		recs, err := s.Peek(17, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		var acked []string
		for _, r := range recs {
			seen[r.ID] = true
			acked = append(acked, r.ID)
		}
		if err := s.Ack(acked); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
	if st := s.Stats(); st.Records != 0 || st.Bytes != 0 {
		t.Fatalf("%+v", st)
	}
}

func FuzzScan(f *testing.F) {
	f.Add(encode(Record{ID: "a", Data: []byte("x")}))
	f.Add([]byte{0x57, 0x50, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 1})
	f.Fuzz(func(t *testing.T, data []byte) {
		scan(data, func(off int64, n int, id, payload []byte) {
			if len(id) == 0 || int(off)+n > len(data) {
				t.Fatal("bad record")
			}
		})
	})
}
