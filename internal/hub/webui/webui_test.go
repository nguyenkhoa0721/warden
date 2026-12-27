package webui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestHandler(t *testing.T) {
	built := newHandler(fstest.MapFS{
		".gitkeep":              {},
		"index.html":            {Data: []byte("<!doctype html>page")},
		"index.html.gz":         {Data: []byte("zipped-page")},
		"assets/app-1a2b.js":    {Data: []byte("code")},
		"assets/plain-1.css":    {Data: []byte("css")},
		"favicon.svg":           {Data: []byte("<svg/>")},
		"assets/app-1a2b.js.gz": {Data: []byte("zipped-code")},
	})
	const immutable = "public, max-age=31536000, immutable"
	tests := []struct {
		name, method, path, accept string
		status                     int
		body, cache, encoding      string
		inlineStyle                bool
	}{
		{name: "root", path: "/", status: 200, body: "<!doctype html>page", cache: "no-cache"},
		{name: "spa fallback", path: "/servers/srv_1", status: 200, body: "<!doctype html>page", cache: "no-cache"},
		{name: "gzip", path: "/", accept: "br, gzip", status: 200, body: "zipped-page", cache: "no-cache", encoding: "gzip"},
		{name: "gzip refused", path: "/", accept: "gzip;q=0", status: 200, body: "<!doctype html>page", cache: "no-cache"},
		{name: "asset", path: "/assets/app-1a2b.js", accept: "gzip", status: 200, body: "zipped-code", cache: immutable, encoding: "gzip"},
		{name: "asset without gz", path: "/assets/plain-1.css", accept: "gzip", status: 200, body: "css", cache: immutable},
		{name: "public file", path: "/favicon.svg", status: 200, body: "<svg/>", cache: "no-cache"},
		{name: "terminal document", path: "/terminal/trm_1", status: 200, body: "<!doctype html>page", cache: "no-cache", inlineStyle: true},
		{name: "head", method: http.MethodHead, path: "/", status: 200, cache: "no-cache"},
		{name: "missing asset", path: "/assets/old-9.js", status: 404},
		{name: "unknown api", path: "/api/v1/nope", status: 404},
		{name: "mcp", path: "/mcp", status: 404},
		{name: "gz not addressable", path: "/assets/app-1a2b.js.gz", status: 404},
		{name: "traversal", path: "/assets/../../webui.go", status: 200, body: "<!doctype html>page", cache: "no-cache"},
		{name: "post", method: http.MethodPost, path: "/", status: 405},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			method := tt.method
			if method == "" {
				method = http.MethodGet
			}
			req := httptest.NewRequest(method, "/", nil)
			req.URL.Path = tt.path
			req.Header.Set("Accept-Encoding", tt.accept)
			w := httptest.NewRecorder()
			built.ServeHTTP(w, req)
			if w.Code != tt.status {
				t.Fatalf("status = %d, want %d", w.Code, tt.status)
			}
			csp := w.Header().Get("Content-Security-Policy")
			if !strings.Contains(csp, "default-src 'self'") || strings.Contains(csp, "unsafe-inline") != tt.inlineStyle {
				t.Errorf("Content-Security-Policy = %q", csp)
			}
			if w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Error("no nosniff header")
			}
			if tt.status != 200 {
				return
			}
			if got := w.Body.String(); got != tt.body {
				t.Errorf("body = %q, want %q", got, tt.body)
			}
			if got := w.Header().Get("Cache-Control"); got != tt.cache {
				t.Errorf("Cache-Control = %q, want %q", got, tt.cache)
			}
			if got := w.Header().Get("Content-Encoding"); got != tt.encoding {
				t.Errorf("Content-Encoding = %q, want %q", got, tt.encoding)
			}
		})
	}
}

func TestNotBuilt(t *testing.T) {
	w := httptest.NewRecorder()
	newHandler(fstest.MapFS{".gitkeep": {}}).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d", w.Code)
	}
}
