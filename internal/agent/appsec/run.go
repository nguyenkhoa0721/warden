package appsec

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const (
	runTimeout = 2 * time.Minute
	maxOutput  = 4 << 10
)

// tail keeps the end of what a program printed, which is where it says what
// went wrong.
type tail struct{ b []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > maxOutput {
		t.b = append(t.b[:0], t.b[len(t.b)-maxOutput:]...)
	}
	return len(p), nil
}

func run(ctx context.Context, program string, args ...string) error {
	if program != cscli {
		return errors.New("unexpected program")
	}
	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	var out tail
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		lines := strings.Split(strings.TrimSpace(string(out.b)), "\n")
		return fmt.Errorf("%w: %.200s", err, lines[len(lines)-1])
	}
	return nil
}
