package terminal

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"warden/internal/hub/auth"
	"warden/internal/hub/store"
)

// castLines decodes asciicast v2 and fails on anything that is not.
func castLines(t *testing.T, cast []byte) (header map[string]any, events [][3]any) {
	t.Helper()
	for i, line := range strings.Split(strings.TrimSuffix(string(cast), "\n"), "\n") {
		if i == 0 {
			if err := json.Unmarshal([]byte(line), &header); err != nil || header["version"] != 2.0 {
				t.Fatalf("header %q: %v", line, err)
			}
			continue
		}
		var e [3]any
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("event %q: %v", line, err)
		}
		events = append(events, e)
	}
	return header, events
}

func TestCast(t *testing.T) {
	cipher, err := store.NewCipher("k", bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	r := &Recorder{Dir: t.TempDir(), Cipher: cipher, Now: func() time.Time { return now }}
	rec, err := r.Start("s1")
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	if err := rec.Resize(120, 40); err != nil {
		t.Fatal(err)
	}
	now = now.Add(1500 * time.Millisecond)
	euro := []byte("\u20ac")
	// A character split between two pieces comes out whole.
	rec.Write(append([]byte("a"), euro[:1]...))
	rec.Write(euro[1:])

	if _, err := r.Cast(auth.RoleOperator, "s1", now); err == nil {
		t.Fatal("an operator read a recording")
	}
	// The session is still running.
	cast, err := r.Cast(auth.RoleOwner, "s1", time.Unix(1000, 0))
	if err != nil {
		t.Fatal(err)
	}
	header, events := castLines(t, cast)
	if header["width"] != 120.0 || header["height"] != 40.0 || header["timestamp"] != 1000.0 {
		t.Fatalf("header %v", header)
	}
	want := [][3]any{{0.0, "r", "120x40"}, {1.5, "o", "a"}, {1.5, "o", "\u20ac"}}
	if len(events) != len(want) {
		t.Fatalf("events %v", events)
	}
	for i := range want {
		if events[i] != want[i] {
			t.Errorf("event %d: %v", i, events[i])
		}
	}

	// Cut off in the middle of a piece, and in the middle of a length.
	path := filepath.Join(r.Dir, "s1"+recordExt)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, keep := range []int{len(raw) - 1, len(raw) - 30, 2} {
		if err := os.WriteFile(path, raw[:keep], 0o600); err != nil {
			t.Fatal(err)
		}
		cast, err := r.Cast(auth.RoleOwner, "s1", now)
		if err != nil {
			t.Fatalf("%d bytes: %v", keep, err)
		}
		castLines(t, cast)
	}
}

func TestCastOfAnOlderRecording(t *testing.T) {
	cipher, err := store.NewCipher("k", bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	r := &Recorder{Dir: t.TempDir(), Cipher: cipher}
	sealed, err := cipher.Seal(recordTable, "chunk", "old:0", []byte("before \xff"))
	if err != nil {
		t.Fatal(err)
	}
	framed := append(binary.BigEndian.AppendUint32(nil, uint32(len(sealed))), sealed...)
	if err := os.WriteFile(filepath.Join(r.Dir, "old"+legacyExt), framed, 0o600); err != nil {
		t.Fatal(err)
	}
	cast, err := r.Cast(auth.RoleOwner, "old", time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	_, events := castLines(t, cast)
	if len(events) != 1 || events[0][2] != "before \ufffd" {
		t.Fatalf("events %v", events)
	}
	if sizes, err := r.Sizes(); err != nil || sizes["old"] != int64(len(framed)) {
		t.Fatalf("sizes %v %v", sizes, err)
	}
}
