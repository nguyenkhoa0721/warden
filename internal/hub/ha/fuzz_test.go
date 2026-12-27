package ha_test

import (
	"context"
	"testing"

	"warden/internal/hub/ha"
)

func FuzzLTX(f *testing.F) {
	f.Add([]byte(`[{"level":0,"min_txid":"0000000000000001","max_txid":"0000000000000001","size":4096,"timestamp":"2026-01-02T03:04:05Z"}]`))
	f.Add([]byte(`[{"timestamp":null},{"timestamp":""}]`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{"error":"x"}`))
	f.Fuzz(func(t *testing.T, out []byte) {
		l := &ha.Litestream{Binary: "/b", ConfigPath: "/c", DBPath: "/d",
			Runner: func(context.Context, string, []string, []string) ([]byte, error) { return out, nil }}
		at, err := l.Newest(context.Background())
		if (err == nil) == at.IsZero() {
			t.Fatalf("time %v with error %v", at, err)
		}
	})
}
