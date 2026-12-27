package terminal

import (
	"context"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestTypingCountsAsActivityAndOthersAreEnded(t *testing.T) {
	typed := make(chan string, 8)
	f := setup(t, func(c *Config) {
		c.Typed = func(_ context.Context, hash []byte) { typed <- string(hash) }
	})
	conn, _ := f.dial("t1", origin)
	welcome(t, conn)
	select {
	case <-typed:
		t.Fatal("an idle terminal counted as activity")
	default:
	}
	for range 3 {
		if err := conn.Write(context.Background(), websocket.MessageBinary, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case got := <-typed:
		if got != "session" {
			t.Fatalf("session %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("typing was not told")
	}
	f.m.EndOthers("u1", []byte("session"))
	f.m.EndOthers("u2", nil)
	if f.m.Active() != 1 {
		t.Fatal("the session to keep was ended")
	}
	f.m.EndOthers("u1", []byte("another"))
	closing(t, conn)
	f.m.Close()
	if len(typed) != 0 {
		t.Fatalf("told %d more times within a minute", len(typed))
	}
}
