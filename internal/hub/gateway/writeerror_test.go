package gateway

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestARepeatingWriteErrorIsLoggedOnceAMinute(t *testing.T) {
	var out bytes.Buffer
	now := time.Unix(1_700_000_000, 0)
	g := &Gateway{log: slog.New(slog.NewTextHandler(&out, nil)), now: func() time.Time { return now },
		logged: map[string]time.Time{}}
	for range 3 {
		g.writeError("touch server")
		g.writeError("store metrics")
		now = now.Add(20 * time.Second)
	}
	g.writeError("touch server")
	if got := strings.Count(out.String(), "touch server"); got != 2 {
		t.Fatalf("logged %d times:\n%s", got, out.String())
	}
	if got := strings.Count(out.String(), "store metrics"); got != 1 {
		t.Fatalf("logged %d times:\n%s", got, out.String())
	}
}
