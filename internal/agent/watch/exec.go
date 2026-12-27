package watch

import (
	"context"
	"io"
	"os/exec"
	"time"
)

type capped struct {
	b     []byte
	limit int
}

func (c *capped) Write(p []byte) (int, error) {
	c.b = append(c.b, p[:min(len(p), c.limit-len(c.b))]...)
	return len(p), nil
}

// Output runs a fixed program with a timeout and returns at most limit bytes of
// its standard output. Arguments must not come from anything untrusted.
func Output(ctx context.Context, timeout time.Duration, limit int, program string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out := &capped{limit: limit}
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.Stdout, cmd.Stderr = out, io.Discard
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	return out.b, err
}
