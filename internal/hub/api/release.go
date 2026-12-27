package api

import (
	"bytes"
	"io"
	"io/fs"
	"net/http"
	"slices"
	"time"

	"warden/internal/hub/ops"
)

// ReleaseFiles are the only names served from the release directory.
var ReleaseFiles = []string{
	"MANIFEST", "MANIFEST.sig",
	"warden-agent-linux-amd64", "warden-agent-linux-arm64",
	"warden-fw-linux-amd64", "warden-fw-linux-arm64",
	"warden-agent.service", "warden-agent-safe.service", "warden-fw-boot.service",
	"install-agent.sh", "uninstall-agent.sh",
}

const (
	maxScript       = 256 << 10
	downloadTimeout = 10 * time.Minute
)

// installScript is the release's installer with this hub's address filled in.
func (s *Server) installScript(w http.ResponseWriter, _ *http.Request) {
	var script []byte
	if s.cfg.Releases != nil {
		if f, err := s.cfg.Releases.Open("install-agent.sh"); err == nil {
			script, err = io.ReadAll(io.LimitReader(f, maxScript))
			if err != nil {
				script = nil
			}
			f.Close()
		}
	}
	if script == nil {
		writeError(w, http.StatusNotFound, ops.CodeNotFound, "the hub has no agent release yet")
		return
	}
	// The origin was checked to be a scheme and a host.
	script = bytes.ReplaceAll(script, []byte("@HUB_URL@"), []byte(s.cfg.Origin))
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	_, _ = w.Write(script) // the client went away; there is nobody to tell
}

func (s *Server) releaseFile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var file fs.File
	var info fs.FileInfo
	if s.cfg.Releases != nil && slices.Contains(ReleaseFiles, name) {
		if f, err := s.cfg.Releases.Open(name); err == nil {
			file = f
			defer f.Close()
			if info, err = f.Stat(); err != nil || !info.Mode().IsRegular() {
				file = nil
			}
		}
	}
	content, seekable := file.(io.ReadSeeker)
	if !seekable {
		writeError(w, http.StatusNotFound, ops.CodeNotFound, ops.ErrNotFound.Message)
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(downloadTimeout))
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, "", info.ModTime(), content)
}
