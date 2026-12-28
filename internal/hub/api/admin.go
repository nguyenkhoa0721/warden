package api

import (
	"net/http"

	"warden/internal/hub/ops"
)

func (s *Server) readiness(w http.ResponseWriter, r *http.Request) error {
	v, err := s.cfg.Ops.Readiness(r.Context(), actor(r))
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) restoreTest(w http.ResponseWriter, r *http.Request) error {
	if err := empty(r); err != nil {
		return err
	}
	id, err := s.cfg.Ops.RunRestoreTest(r.Context(), actor(r))
	if err != nil {
		return err
	}
	return ok(w, map[string]string{"operation_id": id})
}

func (s *Server) probes(w http.ResponseWriter, r *http.Request) error {
	v, err := s.cfg.Ops.Probes(r.Context(), actor(r))
	if err != nil {
		return err
	}
	return list(w, v)
}

func (s *Server) addProbe(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Name    string `json:"name"`
		Kind    string `json:"kind"`
		Address string `json:"address"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	v, err := s.cfg.Ops.AddProbe(r.Context(), actor(r), in.Name, in.Kind, in.Address)
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) deleteProbe(w http.ResponseWriter, r *http.Request) error {
	if err := empty(r); err != nil {
		return err
	}
	if err := s.cfg.Ops.DeleteProbe(r.Context(), actor(r), r.PathValue("id")); err != nil {
		return err
	}
	return done(w)
}

func (s *Server) defence(w http.ResponseWriter, r *http.Request) error {
	v, err := s.cfg.Ops.Defence(r.Context(), actor(r))
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) setDefence(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Enabled bool `json:"enabled"`
		Minutes int  `json:"minutes"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	v, err := s.cfg.Ops.SetDefence(r.Context(), actor(r), in.Enabled, in.Minutes)
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) alertStatus(w http.ResponseWriter, r *http.Request) error {
	v, err := s.cfg.Ops.AlertStatus(r.Context(), actor(r))
	if err != nil {
		return err
	}
	return list(w, v)
}

func (s *Server) testAlerts(w http.ResponseWriter, r *http.Request) error {
	if err := empty(r); err != nil {
		return err
	}
	v, err := s.cfg.Ops.TestAlerts(r.Context(), actor(r))
	if err != nil {
		return err
	}
	return list(w, v)
}

func (s *Server) audit(w http.ResponseWriter, r *http.Request) error {
	p, err := pageRequest(r)
	if err != nil {
		return err
	}
	v, err := s.cfg.Ops.AuditLog(r.Context(), actor(r), p)
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) recordings(w http.ResponseWriter, r *http.Request) error {
	v, err := s.cfg.Ops.TerminalRecordings(r.Context(), actor(r))
	if err != nil {
		return err
	}
	return list(w, v)
}

func (s *Server) recording(w http.ResponseWriter, r *http.Request) error {
	v, err := s.cfg.Ops.TerminalRecording(r.Context(), actor(r), r.PathValue("id"))
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) settings(w http.ResponseWriter, r *http.Request) error {
	v, err := s.cfg.Ops.Settings(r.Context(), actor(r))
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) setSettings(w http.ResponseWriter, r *http.Request) error {
	body, err := readBody(r)
	if err != nil {
		return err
	}
	var in ops.Settings
	if err := parse(body, &in); err != nil {
		return err
	}
	needed := false
	for section, keys := range in {
		for key, value := range keys {
			// What was read back for a secret is not a new value.
			if _, placeholder := value.(map[string]any); !placeholder && ops.SettingNeedsStepUp(section, key) {
				needed = true
			}
		}
	}
	if needed {
		if proceed, err := s.stepUp(w, r, body); !proceed {
			return err
		}
	}
	who := actor(r)
	who.Addr = s.clientIP(r)
	warnings, err := s.cfg.Ops.SetSettings(r.Context(), who, in)
	if err != nil {
		return err
	}
	if s.cfg.SettingsChanged != nil {
		s.cfg.SettingsChanged(r.Context())
	}
	if len(warnings) > 0 {
		return ok(w, map[string]any{"warnings": warnings})
	}
	return done(w)
}

func (s *Server) terminal(w http.ResponseWriter, r *http.Request) error {
	if s.cfg.Terminals == nil {
		return ops.ErrUnavailable
	}
	// A WebSocket upgrade is a GET, which the CSRF check lets through.
	if !s.cfg.Auth.SameOrigin(r) {
		return ops.ErrForbidden
	}
	return s.cfg.Terminals.Serve(w, r, actor(r), tokenHash(r))
}

func (s *Server) coolify(w http.ResponseWriter, r *http.Request) error {
	return webhook(s.cfg.Coolify, w, r)
}

func (s *Server) deployHook(w http.ResponseWriter, r *http.Request) error {
	return webhook(s.cfg.Deploys, w, r)
}

func webhook(h http.Handler, w http.ResponseWriter, r *http.Request) error {
	if h == nil {
		return ops.ErrNotFound
	}
	// The receiver checks the sender's address, which behind a proxy is in the
	// header only the proxy is believed about.
	if ip := info(r.Context()).ip; ip.IsValid() {
		r.RemoteAddr = netipPort(ip)
	}
	h.ServeHTTP(w, r)
	return nil
}
