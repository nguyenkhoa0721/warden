package ops

import (
	"testing"
	"time"
)

func TestSpanReadsLikeAPersonWouldSayIt(t *testing.T) {
	for d, want := range map[time.Duration]string{
		10 * time.Second:               "1 minute",
		95 * time.Minute:               "95 minutes",
		4 * time.Hour:                  "4 hours",
		4*time.Hour - time.Second:      "4 hours",
		24 * time.Hour:                 "24 hours",
		7*24*time.Hour - 2*time.Minute: "7 days",
	} {
		if got := span(d); got != want {
			t.Errorf("%s: got %q, want %q", d, got, want)
		}
	}
}
