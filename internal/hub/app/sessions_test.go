package app

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"warden/internal/signer/authtest"
)

func TestRemovingAPasskeyEndsWhatItOpened(t *testing.T) {
	h := startHub(t, nil)
	first := h.browser()
	first.setup(h.code, "An")
	begin := first.call("POST", "/passkeys/begin", map[string]string{"name": "phone"})
	second := h.browser()
	second.key = authtest.New(testRP, testOrigin)
	registration := second.register(begin["creation_options"])
	first.approve("passkey.add", map[string]any{"name": "phone", "registration_token": begin["registration_token"],
		"registration": registration})
	second.login()

	keys, _ := second.call("GET", "/passkeys", nil)["items"].([]any)
	var original string
	for _, k := range keys {
		if object(k)["name"] != "phone" {
			original, _ = object(k)["id"].(string)
		}
	}
	stream := openStream(t, first)
	second.approve("passkey.remove", map[string]any{"passkey_id": original})

	if status, _ := first.request("GET", "/session", nil, nil); status != http.StatusUnauthorized {
		t.Errorf("the session of the removed passkey: %d", status)
	}
	if status, _ := second.request("GET", "/session", nil, nil); status != http.StatusOK {
		t.Errorf("the session that removed it with another passkey: %d", status)
	}
	ended(t, stream)
}

func TestAnOpenStreamDoesNotKeepASessionAlive(t *testing.T) {
	var ahead atomic.Int64
	h := startHub(t, func(c *Config) {
		c.Now = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
		c.Stream.Heartbeat = 10 * time.Millisecond
	})
	b := h.browser()
	b.setup(h.code, "An")
	stream := openStream(t, b)
	ahead.Store(int64(61 * time.Minute))
	ended(t, stream)
}

func openStream(t *testing.T, b *browser) io.Reader {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, "GET", b.url+"/api/v1/stream", nil)
	must(t, err)
	req.Host = testRP
	req.Header.Set("Cookie", b.cookie)
	res, err := http.DefaultClient.Do(req)
	must(t, err)
	t.Cleanup(func() { res.Body.Close() })
	r := bufio.NewReader(res.Body)
	if _, err := r.ReadString('\n'); err != nil || res.StatusCode != 200 {
		t.Fatal(res.StatusCode, err)
	}
	return r
}

// ended fails unless the hub closes the stream.
func ended(t *testing.T, stream io.Reader) {
	t.Helper()
	if _, err := io.Copy(io.Discard, stream); err != nil {
		t.Fatalf("the stream stayed open: %v", err)
	}
}
