// Package webui embeds the built web UI and serves it.
//
// The build output in dist is produced by "pnpm build" in web/ and is not kept
// in version control, so the package also compiles when only .gitkeep is there.
package webui

import (
	"embed"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
)

//go:embed all:dist
var embedded embed.FS

// The policy for every document. Primer draws its check marks with data: images;
// otherwise the UI loads nothing from elsewhere and needs
// no inline script or style.
const (
	policy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; " +
		"object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
	// xterm.js creates <style> elements at run time, so the terminal document,
	// and only that one, allows them. The UI opens it with a full page load.
	terminalPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; " +
		"object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)

// Handler serves the embedded UI. Mount it at "/" behind the API and MCP routes.
func Handler() http.Handler {
	dist, err := fs.Sub(embedded, "dist")
	if err != nil {
		// Only an invalid path fails, and "dist" is a constant.
		panic(err)
	}
	return newHandler(dist)
}

func newHandler(files fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", policy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Strict-Transport-Security", "max-age=31536000")

		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		// An unknown API path must not answer with the UI.
		if first, _, _ := strings.Cut(name, "/"); first == "api" || first == "mcp" {
			http.NotFound(w, r)
			return
		}
		asset := strings.HasPrefix(name, "assets/")
		if name != "index.html" && name != ".gitkeep" && !strings.HasSuffix(name, ".gz") && isFile(files, name) {
			cache := "no-cache"
			if asset {
				// Vite puts a content hash in every name under assets/.
				cache = "public, max-age=31536000, immutable"
			}
			serve(w, r, files, name, cache)
			return
		}
		// A missing asset is a 404: answering with HTML would be cached as code.
		if asset {
			http.NotFound(w, r)
			return
		}
		if !isFile(files, "index.html") {
			http.Error(w, "the web UI is not built; run make web", http.StatusServiceUnavailable)
			return
		}
		if strings.HasPrefix(name, "terminal/") {
			h.Set("Content-Security-Policy", terminalPolicy)
		}
		serve(w, r, files, "index.html", "no-cache")
	})
}

func isFile(files fs.FS, name string) bool {
	info, err := fs.Stat(files, name)
	return err == nil && info.Mode().IsRegular()
}

func serve(w http.ResponseWriter, r *http.Request, files fs.FS, name, cache string) {
	h := w.Header()
	contentType := mime.TypeByExtension(path.Ext(name))
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	source := name
	if isFile(files, name+".gz") {
		h.Add("Vary", "Accept-Encoding")
		if acceptsGzip(r.Header.Get("Accept-Encoding")) {
			source = name + ".gz"
		}
	}
	body, err := fs.ReadFile(files, source)
	if err != nil {
		http.Error(w, "read web UI file", http.StatusInternalServerError)
		return
	}
	if source != name {
		h.Set("Content-Encoding", "gzip")
	}
	h.Set("Content-Type", contentType)
	h.Set("Cache-Control", cache)
	h.Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body) // the client went away; there is nobody to tell
}

// acceptsGzip reports whether the header lists gzip without refusing it.
func acceptsGzip(header string) bool {
	for _, part := range strings.Split(header, ",") {
		coding, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if !strings.EqualFold(strings.TrimSpace(coding), "gzip") {
			continue
		}
		q, ok := strings.CutPrefix(strings.TrimSpace(params), "q=")
		if !ok {
			return true
		}
		weight, err := strconv.ParseFloat(q, 64)
		return err == nil && weight > 0
	}
	return false
}
