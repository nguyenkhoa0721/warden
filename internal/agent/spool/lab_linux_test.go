//go:build lab

package spool

import (
	"fmt"
	"syscall"
	"testing"
)

// TestLabDiskReallyFull fills a small tmpfs of its own.
func TestLabDiskReallyFull(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mount("tmpfs", dir, "tmpfs", 0, "size=64k"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := syscall.Unmount(dir, 0); err != nil {
			t.Error(err)
		}
	})
	// The free-space guard is told to stand aside so that writes fail.
	s := open(t, dir, Options{})
	t.Cleanup(func() { s.Close() }) // runs before the unmount
	var written []string
	var failed error
	for i := 0; failed == nil && i < 100; i++ {
		id := fmt.Sprintf("%03d", i)
		data := append([]byte("data "+id), make([]byte, 3000)...)
		if failed = s.Append(Record{ID: id, Class: Critical, Data: data}); failed == nil {
			written = append(written, id)
		}
	}
	if failed == nil || len(written) == 0 {
		t.Fatal("disk never filled", failed)
	}
	reopened := open(t, dir, Options{})
	t.Cleanup(func() { reopened.Close() })
	for _, s := range []*Spool{s, reopened} {
		recs, err := s.Peek(1000, 1<<30)
		if err != nil || len(recs) != len(written) || s.Stats().Corrupt != 0 {
			t.Fatal(len(recs), len(written), s.Stats(), err)
		}
	}
	if err := s.Ack(written); err != nil {
		t.Fatal(err)
	}
	add(t, s, Critical, "again")
	equal(t, ids(t, s), "again")
}
