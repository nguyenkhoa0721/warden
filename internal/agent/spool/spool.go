// Package spool is a bounded queue on disk for what the agent still has to
// send to the hub.
//
// Delivery is at least once: a record stays until it is acknowledged, and
// after a restart records of a partly acknowledged segment are sent again. The
// hub removes duplicates by ID.
//
// Each class is kept in its own numbered segment files of checksummed records.
// A segment is deleted when every record in it has been acknowledged.
package spool

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// Class decides what is sent first and what is given up first.
type Class uint8

const (
	// Metrics is dropped first and sent last.
	Metrics Class = iota
	// Event is a security event.
	Event
	// Critical is a security event that is synced to disk before Append
	// returns and is still written when the disk is nearly full.
	Critical
	classes
)

// Record is one queued message.
type Record struct {
	ID    string
	Class Class
	Data  []byte
}

const (
	// DefaultMaxBytes is the most the spool keeps on disk.
	DefaultMaxBytes     = 200 << 20
	defaultSegmentBytes = 4 << 20
	defaultMinFree      = 0.05
	plentyFree          = 5 << 30 // bytes

	// MaxRecordBytes is the largest Data accepted.
	MaxRecordBytes = 1 << 20
	maxIDBytes     = 128

	headerBytes = 10 // magic, length, checksum
	magic       = 0x5750
	extension   = ".seg"
)

var (
	// ErrDiskLow means the record was not written because the disk is
	// nearly full.
	ErrDiskLow = errors.New("disk nearly full")
	// ErrFull means the spool holds only records worth more than this one.
	ErrFull = errors.New("spool full")
	// ErrInvalid means the record has a bad ID, class or size.
	ErrInvalid = errors.New("invalid record")
	// ErrClosed means Close has been called.
	ErrClosed = errors.New("spool closed")

	castagnoli = crc32.MakeTable(crc32.Castagnoli)
)

// Options bound a spool. Zero values take the defaults.
type Options struct {
	MaxBytes     int64
	SegmentBytes int64
	MinFree      float64
	// Free reports the fraction of the disk that is free.
	Free func(dir string) (float64, error)
}

// Spool is safe for concurrent use. Only one may be open on a directory.
type Spool struct {
	dir string
	opt Options

	mu       sync.Mutex
	closed   bool
	segments [classes][]*segment // oldest first
	active   [classes]*os.File   // appends to the last segment of the class
	next     uint64
	size     int64
	loaded   map[string][]*segment // ID to the loaded segments holding it
	stats    Stats
}

type segment struct {
	class Class
	seq   uint64
	size  int64
	count int // records not yet acknowledged
	// index is read from disk when the segment is first sent from.
	index    []entry
	isLoaded bool
}

type entry struct {
	id    string
	off   int64
	n     int // whole record, header included
	acked bool
}

// Stats counts what the spool holds and what it gave up.
type Stats struct {
	Bytes   int64
	Records int
	Dropped uint64 // records discarded to stay within bounds
	Corrupt uint64 // damaged stretches skipped while reading
}

// Open reads the spool in dir, creating it when needed. Damaged records are
// skipped, never fatal.
func Open(dir string, opt Options) (*Spool, error) {
	if opt.MaxBytes <= 0 {
		opt.MaxBytes = DefaultMaxBytes
	}
	if opt.SegmentBytes <= 0 {
		opt.SegmentBytes = defaultSegmentBytes
	}
	opt.SegmentBytes = min(opt.SegmentBytes, max(opt.MaxBytes/4, 1))
	if opt.MinFree <= 0 {
		opt.MinFree = defaultMinFree
	}
	if opt.Free == nil {
		opt.Free = freeFraction
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create spool directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("protect spool directory: %w", err)
	}
	s := &Spool{dir: dir, opt: opt, loaded: map[string][]*segment{}}
	names, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read spool directory: %w", err)
	}
	for _, de := range names {
		class, seq, ok := parseName(de.Name())
		if !ok || !de.Type().IsRegular() {
			continue
		}
		seg := &segment{class: class, seq: seq}
		s.next = max(s.next, seq+1)
		data, err := s.readSegment(seg)
		if err != nil {
			return nil, err
		}
		seg.size = int64(len(data))
		corrupt := scan(data, func(int64, int, []byte, []byte) { seg.count++ })
		s.stats.Corrupt += uint64(corrupt)
		if seg.count == 0 {
			if err := os.Remove(s.path(seg)); err != nil {
				return nil, fmt.Errorf("remove empty segment: %w", err)
			}
			continue
		}
		s.size += seg.size
		s.segments[class] = append(s.segments[class], seg)
	}
	for _, list := range s.segments {
		slices.SortFunc(list, func(a, b *segment) int { return int(int64(a.seq) - int64(b.seq)) })
	}
	return s, nil
}

// Append queues a record. Critical records are on stable storage when it
// returns nil; others survive a crash of the agent but not a power cut.
func (s *Spool) Append(r Record) error {
	if r.Class >= classes || r.ID == "" || len(r.ID) > maxIDBytes || len(r.Data) > MaxRecordBytes {
		return ErrInvalid
	}
	rec := encode(r)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if r.Class != Critical {
		// An unreadable disk must not silence the agent.
		if free, err := s.opt.Free(s.dir); err == nil && free < s.opt.MinFree {
			s.stats.Dropped++
			return ErrDiskLow
		}
	}
	if err := s.makeRoom(r.Class, int64(len(rec))); err != nil {
		s.stats.Dropped++
		return err
	}
	seg, f, err := s.activeSegment(r.Class, int64(len(rec)))
	if err != nil {
		return err
	}
	if _, err := f.Write(rec); err != nil {
		// Cut off the partial record; a fresh segment takes the next one.
		terr := f.Truncate(seg.size)
		s.seal(r.Class)
		if seg.count == 0 {
			s.remove(seg)
		}
		return errors.Join(fmt.Errorf("write spool: %w", err), terr)
	}
	if seg.isLoaded {
		seg.index = append(seg.index, entry{id: r.ID, off: seg.size, n: len(rec)})
		s.loaded[r.ID] = append(s.loaded[r.ID], seg)
	}
	seg.size += int64(len(rec))
	seg.count++
	s.size += int64(len(rec))
	if r.Class == Critical {
		if err := f.Sync(); err != nil {
			return fmt.Errorf("sync spool: %w", err)
		}
	}
	return nil
}

// makeRoom discards the oldest segments of the least valuable classes, never
// of one worth more than the record coming in.
func (s *Spool) makeRoom(class Class, n int64) error {
	for s.size+n > s.opt.MaxBytes {
		var victim *segment
		for c := Metrics; c <= class && victim == nil; c++ {
			if len(s.segments[c]) > 0 {
				victim = s.segments[c][0]
			}
		}
		if victim == nil {
			return ErrFull
		}
		s.stats.Dropped += uint64(victim.count)
		if err := s.remove(victim); err != nil {
			return err
		}
	}
	return nil
}

func (s *Spool) activeSegment(class Class, n int64) (*segment, *os.File, error) {
	if f := s.active[class]; f != nil {
		seg := s.segments[class][len(s.segments[class])-1]
		if seg.size+n <= s.opt.SegmentBytes || seg.size == 0 {
			return seg, f, nil
		}
		s.seal(class)
	}
	// Segments from before a restart are never appended to: their tail may
	// be torn.
	seg := &segment{class: class, seq: s.next}
	f, err := os.OpenFile(s.path(seg), os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("create segment: %w", err)
	}
	if class == Critical {
		if err := syncDir(s.dir); err != nil {
			f.Close()
			return nil, nil, err
		}
	}
	s.next++
	s.active[class] = f
	s.segments[class] = append(s.segments[class], seg)
	return seg, f, nil
}

func (s *Spool) seal(class Class) {
	if f := s.active[class]; f != nil {
		// Critical data is already synced; for the rest there is nothing
		// to do about an error.
		_ = f.Close()
		s.active[class] = nil
	}
}

func (s *Spool) remove(seg *segment) error {
	list := s.segments[seg.class]
	i := slices.Index(list, seg)
	if i < 0 {
		return nil
	}
	if i == len(list)-1 {
		s.seal(seg.class)
	}
	if err := os.Remove(s.path(seg)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove segment: %w", err)
	}
	for _, e := range seg.index {
		s.forget(e.id, seg)
	}
	s.size -= seg.size
	s.segments[seg.class] = slices.Delete(list, i, i+1)
	return nil
}

func (s *Spool) forget(id string, seg *segment) {
	left := slices.DeleteFunc(s.loaded[id], func(x *segment) bool { return x == seg })
	if len(left) == 0 {
		delete(s.loaded, id)
	} else {
		s.loaded[id] = left
	}
}

// Peek returns up to maxRecords unacknowledged records and about maxBytes of
// data (always at least one record): critical first, then events, then
// metrics, each oldest first. It does not remove them; until Ack, the next
// call returns them again.
func (s *Spool) Peek(maxRecords, maxBytes int) ([]Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrClosed
	}
	var out []Record
	total := 0
	for c := int(classes) - 1; c >= 0; c-- {
		for _, seg := range slices.Clone(s.segments[c]) {
			if len(out) >= maxRecords {
				return out, nil
			}
			data, err := s.load(seg)
			if errors.Is(err, os.ErrNotExist) {
				// Deleted from outside: it must not block the queue.
				s.stats.Corrupt++
				err = s.remove(seg)
				if err == nil {
					continue
				}
			}
			if err != nil {
				return out, err
			}
			for _, e := range seg.index {
				if e.acked {
					continue
				}
				id, payload, ok := decode(data, e.off, e.n)
				if !ok {
					// Damaged since it was indexed: give it up, or it
					// would block the segment for ever.
					s.stats.Corrupt++
					s.ack(e.id)
					continue
				}
				if len(out) >= maxRecords || len(out) > 0 && total+len(payload) > maxBytes {
					return out, nil
				}
				total += len(payload)
				out = append(out, Record{ID: string(id), Class: seg.class, Data: slices.Clone(payload)})
			}
		}
	}
	return out, nil
}

// load reads a segment and, the first time, indexes it.
func (s *Spool) load(seg *segment) ([]byte, error) {
	data, err := s.readSegment(seg)
	if err != nil {
		return nil, err
	}
	if seg.isLoaded {
		return data, nil
	}
	scan(data, func(off int64, n int, id, _ []byte) {
		e := entry{id: string(id), off: off, n: n}
		seg.index = append(seg.index, e)
		s.loaded[e.id] = append(s.loaded[e.id], seg)
	})
	seg.isLoaded = true
	seg.count = len(seg.index)
	if seg.count == 0 {
		return data, s.remove(seg)
	}
	return data, nil
}

// Ack removes records that Peek returned. Unknown IDs are ignored.
func (s *Spool) Ack(ids []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	var errs []error
	for _, id := range ids {
		errs = append(errs, s.ack(id))
	}
	return errors.Join(errs...)
}

func (s *Spool) ack(id string) error {
	var errs []error
	for _, seg := range slices.Clone(s.loaded[id]) {
		for i := range seg.index {
			if e := &seg.index[i]; e.id == id && !e.acked {
				e.acked = true
				seg.count--
			}
		}
		s.forget(id, seg)
		if seg.count == 0 {
			errs = append(errs, s.remove(seg))
		}
	}
	return errors.Join(errs...)
}

// Stats reports the current size and what has been lost since Open.
func (s *Spool) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.stats
	st.Bytes = s.size
	for _, list := range s.segments {
		for _, seg := range list {
			st.Records += seg.count
		}
	}
	return st
}

// Close syncs and closes the open segments.
func (s *Spool) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var errs []error
	for _, f := range s.active {
		if f != nil {
			errs = append(errs, f.Sync(), f.Close())
		}
	}
	return errors.Join(errs...)
}

func (s *Spool) path(seg *segment) string {
	return filepath.Join(s.dir, fmt.Sprintf("%d-%016x%s", seg.class, seg.seq, extension))
}

func parseName(name string) (Class, uint64, bool) {
	base, ok := strings.CutSuffix(name, extension)
	c, seq, ok2 := strings.Cut(base, "-")
	if !ok || !ok2 || len(seq) != 16 {
		return 0, 0, false
	}
	class, err := strconv.ParseUint(c, 10, 8)
	n, err2 := strconv.ParseUint(seq, 16, 63)
	if err != nil || err2 != nil || class >= uint64(classes) {
		return 0, 0, false
	}
	return Class(class), n, true
}

// readSegment reads no more than a segment can legitimately hold.
func (s *Spool) readSegment(seg *segment) ([]byte, error) {
	f, err := os.OpenFile(s.path(seg), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("open segment: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, s.opt.MaxBytes+MaxRecordBytes+headerBytes+maxIDBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read segment: %w", err)
	}
	return data, nil
}

// A record is: magic (2), body length (4), CRC-32C of length and body (4),
// then the body: ID length (1), ID, data.
func encode(r Record) []byte {
	body := 1 + len(r.ID) + len(r.Data)
	b := make([]byte, headerBytes+body)
	binary.BigEndian.PutUint16(b, magic)
	binary.BigEndian.PutUint32(b[2:], uint32(body))
	b[headerBytes] = byte(len(r.ID))
	copy(b[headerBytes+1:], r.ID)
	copy(b[headerBytes+1+len(r.ID):], r.Data)
	binary.BigEndian.PutUint32(b[6:], checksum(b))
	return b
}

func checksum(rec []byte) uint32 {
	return crc32.Update(crc32.Checksum(rec[2:6], castagnoli), castagnoli, rec[headerBytes:])
}

// parse reads the record at the start of b and returns its whole length.
func parse(b []byte) (n int, id, data []byte, ok bool) {
	if len(b) < headerBytes+1 || binary.BigEndian.Uint16(b) != magic {
		return 0, nil, nil, false
	}
	body := int(binary.BigEndian.Uint32(b[2:]))
	if body < 1 || body > 1+maxIDBytes+MaxRecordBytes || body > len(b)-headerBytes {
		return 0, nil, nil, false
	}
	n = headerBytes + body
	rec := b[:n]
	idLen := int(rec[headerBytes])
	// An ID and no data makes idLen exactly body-1.
	if idLen == 0 || idLen >= body || binary.BigEndian.Uint32(rec[6:]) != checksum(rec) {
		return 0, nil, nil, false
	}
	return n, rec[headerBytes+1 : headerBytes+1+idLen], rec[headerBytes+1+idLen:], true
}

func decode(data []byte, off int64, n int) (id, payload []byte, ok bool) {
	if off+int64(n) > int64(len(data)) {
		return nil, nil, false
	}
	_, id, payload, ok = parse(data[off : off+int64(n)])
	return id, payload, ok
}

// scan calls f for every intact record and returns how many damaged stretches
// it stepped over to find the next one.
func scan(data []byte, f func(off int64, n int, id, payload []byte)) (corrupt int) {
	damaged := false
	for off := 0; off < len(data); {
		n, id, payload, ok := parse(data[off:])
		if !ok {
			if !damaged {
				corrupt++
				damaged = true
			}
			off++
			continue
		}
		damaged = false
		f(int64(off), n, id, payload)
		off += n
	}
	return corrupt
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open spool directory: %w", err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("sync spool directory: %w", err)
	}
	return nil
}

// freeFraction counts a disk with plenty left as entirely free: 5% of a large
// one is far more than the spool can ever use.
func freeFraction(dir string) (float64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	if st.Blocks == 0 {
		return 0, errors.New("file system reports no blocks")
	}
	if uint64(st.Bavail) >= plentyFree/max(uint64(st.Bsize), 1) {
		return 1, nil
	}
	return float64(st.Bavail) / float64(st.Blocks), nil
}
