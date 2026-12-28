package coolify_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"unicode/utf8"

	"warden/internal/core"
	"warden/internal/hub/adapter/coolify"
)

const secret = "s3cretpath-s3cretpath-01"

const deploy = `{"success":true,"message":"x","event":"deployment_success","application_name":"api",
"application_uuid":"a1","deployment_uuid":"d1","project":"p","environment":"production",
"fqdn":"api.example.com","brand_new_field":{"a":[1]},"pull_request_id":"oops"}`

func TestReceiver(t *testing.T) {
	var got []coolify.Change
	var sinkErr error
	h, err := coolify.NewReceiver(coolify.ReceiverConfig{
		Secret:  secret,
		Allowed: func(a netip.Addr) bool { return a == netip.MustParseAddr("192.0.2.1") },
		Sink: func(_ context.Context, c coolify.Change) error {
			if sinkErr == nil {
				got = append(got, c)
			}
			return sinkErr
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/api/v1/hooks/coolify/{secret}", h)
	call := func(method, key, from, body string) int {
		r := httptest.NewRequest(method, "/api/v1/hooks/coolify/"+key, strings.NewReader(body))
		r.RemoteAddr = from
		r.Header.Set("X-Forwarded-For", "192.0.2.1")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code
	}
	const ok = "192.0.2.1:5000"
	cases := []struct {
		name, method, key, from, body string
		want                          int
	}{
		{"wrong secret", "POST", secret + "x", ok, deploy, 404},
		{"wrong sender", "POST", secret, "198.51.100.1:1", deploy, 404},
		{"get", "GET", secret, ok, "", 405},
		{"too big", "POST", secret, ok, `{"event":"` + strings.Repeat("a", 300<<10) + `"}`, 413},
		{"not json", "POST", secret, ok, "<html>", 400},
		{"no event", "POST", secret, ok, `{}`, 400},
		{"not a change", "POST", secret, ok, `{"event":"test"}`, 204},
		{"deploy", "POST", secret, ok, deploy, 204},
		{"resent", "POST", secret, ok, deploy, 204},
	}
	for _, c := range cases {
		if code := call(c.method, c.key, c.from, c.body); code != c.want {
			t.Errorf("%s: %d, want %d", c.name, code, c.want)
		}
	}
	if len(got) != 1 || got[0].Kind != core.EventDeploy || got[0].Subject != "api" || got[0].Attributes["deployment_uuid"] != "d1" {
		t.Fatalf("changes: %+v", got)
	}
	sinkErr = errors.New("db down")
	other := strings.Replace(deploy, "d1", "d2", 1)
	if code := call("POST", secret, ok, other); code != 503 {
		t.Errorf("sink failure: %d", code)
	}
	sinkErr = nil
	if call("POST", secret, ok, other); len(got) != 2 {
		t.Error("retry after a failure was dropped")
	}
	if _, err := coolify.NewReceiver(coolify.ReceiverConfig{Secret: "short"}); err == nil {
		t.Error("short secret accepted")
	}
}

func FuzzParseNotification(f *testing.F) {
	f.Add([]byte(deploy))
	f.Add([]byte(`{"event":"status_changed","resource_name":"\u0000\u202e"}`))
	f.Add([]byte(`{"event":1}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		n, err := coolify.ParseNotification(b)
		if err != nil {
			return
		}
		c, ok := n.Change()
		if !ok {
			return
		}
		for _, v := range c.Attributes {
			if len(v) > core.MaxAttributeBytes || !utf8.ValidString(v) || strings.ContainsRune(v, 0) {
				t.Fatalf("attribute %q", v)
			}
		}
	})
}

func TestClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-SECRET" || r.Method != "GET" {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/api/v1/servers":
			w.Write([]byte(`[{"uuid":"s1","name":"web","ip":"10.0.0.2","port":22,"user":"root","settings":{}}]`))
		case "/api/v1/deployments/d1":
			w.Write([]byte(`{"deployment_uuid":"d1","commit":"abc","commit_message":"fix","logs":"..."}`))
		case "/api/v1/deployments/applications/a1":
			w.Write([]byte(`{"count":1,"deployments":[{"deployment_uuid":"d1"}]}`))
		default:
			http.Redirect(w, r, "http://169.254.169.254/", http.StatusFound)
		}
	}))
	defer srv.Close()
	c, err := coolify.NewClient(coolify.ClientConfig{BaseURL: srv.URL, Token: "tok-SECRET", AllowHTTP: true, HTTP: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if s, err := c.Servers(ctx); err != nil || len(s) != 1 || s[0].IP != "10.0.0.2" {
		t.Errorf("servers: %v %v", s, err)
	}
	if d, err := c.Deployment(ctx, "d1"); err != nil || d.Commit != "abc" || d.CommitMessage != "fix" {
		t.Errorf("deployment: %+v %v", d, err)
	}
	if d, err := c.ApplicationDeployments(ctx, "a1", 5); err != nil || len(d) != 1 {
		t.Errorf("list: %v %v", d, err)
	}
	if _, err := c.Deployments(ctx); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("redirect: %v", err)
	}
	if _, err := c.Deployment(ctx, "../servers"); err == nil {
		t.Error("path traversal accepted")
	}
	if _, err := coolify.NewClient(coolify.ClientConfig{BaseURL: srv.URL, Token: "t"}); err == nil {
		t.Error("plain http accepted")
	}
}

// Another tool's report is worded without Coolify and keeps its commit.
func TestReceiverPlain(t *testing.T) {
	var got []coolify.Change
	h, err := coolify.NewReceiver(coolify.ReceiverConfig{
		Secret: secret, Plain: true,
		Allowed: func(netip.Addr) bool { return true },
		Sink: func(_ context.Context, c coolify.Change) error {
			got = append(got, c)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/api/v1/hooks/deploy/{secret}", h)
	body := `{"event":"deployment_success","application_name":"api","commit":"abc123","author":"ann"}`
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("POST", "/api/v1/hooks/deploy/"+secret, strings.NewReader(body)))
	if w.Code != 204 || len(got) != 1 {
		t.Fatal(w.Code, got)
	}
	c := got[0]
	if c.Title != "Deployment succeeded" || c.Attributes["commit"] != "abc123" || c.Attributes["author"] != "ann" ||
		c.Attributes["coolify_event"] != "" {
		t.Errorf("%q %v", c.Title, c.Attributes)
	}
}
