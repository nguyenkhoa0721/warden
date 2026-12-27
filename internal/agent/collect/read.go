package collect

import (
	"io"
	"os"
	"strconv"
)

// reader reads small /proc and /sys files into one buffer that is reused, so a
// pass over thousands of processes does not allocate one per file. The result
// is valid until the next read.
type reader struct{ buf []byte }

func (r *reader) read(path string, limit int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	n := 0
	for n < limit {
		if n == len(r.buf) {
			r.buf = append(r.buf, make([]byte, max(4096, len(r.buf)))...)
		}
		m, err := f.Read(r.buf[n:min(len(r.buf), limit)])
		n += m
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	return r.buf[:n], nil
}

// pids lists the process directories under /proc.
func pids(procDir string) ([]int, error) {
	d, err := os.Open(procDir)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	names, err := d.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	out := make([]int, 0, len(names))
	for _, n := range names {
		if n[0] < '1' || n[0] > '9' {
			continue
		}
		if pid, err := strconv.Atoi(n); err == nil {
			out = append(out, pid)
		}
	}
	return out, nil
}
