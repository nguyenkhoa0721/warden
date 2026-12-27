package api

import (
	"math"
	"net/http"
	"time"

	"warden/internal/hub/ops"
	"warden/internal/policy"
)

func (s *Server) firewall(w http.ResponseWriter, r *http.Request) error {
	v, err := s.cfg.Ops.Firewall(r.Context(), actor(r))
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) preview(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Rules     []policy.Rule `json:"rules"`
		ServerIDs []string      `json:"server_ids"`
		Mode      string        `json:"mode"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	v, err := s.cfg.Ops.Preview(r.Context(), actor(r), in.Rules, in.ServerIDs, in.Mode)
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) policyVersions(w http.ResponseWriter, r *http.Request) error {
	p, err := pageRequest(r)
	if err != nil {
		return err
	}
	v, err := s.cfg.Ops.PolicyVersions(r.Context(), actor(r), p)
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) policyVersion(w http.ResponseWriter, r *http.Request) error {
	n, err := atoi(r.PathValue("n"), -1)
	if err != nil || n < 0 {
		return ops.ErrInvalid
	}
	v, err := s.cfg.Ops.PolicyVersion(r.Context(), actor(r), n)
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) suggestions(w http.ResponseWriter, r *http.Request) error {
	v, err := s.cfg.Ops.Suggestions(r.Context(), actor(r))
	if err != nil {
		return err
	}
	return list(w, v)
}

func (s *Server) dismissSuggestion(w http.ResponseWriter, r *http.Request) error {
	if err := empty(r); err != nil {
		return err
	}
	if err := s.cfg.Ops.DismissSuggestion(r.Context(), actor(r), r.PathValue("id")); err != nil {
		return err
	}
	return done(w)
}

func (s *Server) blocked(w http.ResponseWriter, r *http.Request) error {
	p, err := pageRequest(r)
	if err != nil {
		return err
	}
	v, err := s.cfg.Ops.Blocked(r.Context(), actor(r), r.URL.Query().Get("server_id"), p)
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) connections(w http.ResponseWriter, r *http.Request) error {
	v, err := s.cfg.Ops.Connections(r.Context(), actor(r))
	if err != nil {
		return err
	}
	return ok(w, v)
}

func port(n int) (uint16, error) {
	if n < 1 || n > math.MaxUint16 {
		return 0, ops.ErrInvalid
	}
	return uint16(n), nil
}

func (s *Server) testConnection(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		From string `json:"from"`
		To   string `json:"to"`
		Port int    `json:"port"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	p, err := port(in.Port)
	if err != nil {
		return err
	}
	id, err := s.cfg.Ops.TestConnection(r.Context(), actor(r), in.From, in.To, p)
	if err != nil {
		return err
	}
	return ok(w, map[string]string{"operation_id": id})
}

func (s *Server) explain(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	n, err := atoi(q.Get("port"), 0)
	if err != nil {
		return err
	}
	p, err := port(n)
	if err != nil {
		return err
	}
	v, err := s.cfg.Ops.Explain(r.Context(), actor(r), q.Get("from"), q.Get("to"), p)
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) bans(w http.ResponseWriter, r *http.Request) error {
	p, err := pageRequest(r)
	if err != nil {
		return err
	}
	v, err := s.cfg.Ops.Bans(r.Context(), actor(r), p)
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) addBan(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		CIDR    string `json:"cidr"`
		Reason  string `json:"reason"`
		Seconds int64  `json:"expires_in_seconds"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.Seconds < 0 || in.Seconds > 366*24*3600 {
		return ops.ErrInvalid
	}
	v, err := s.cfg.Ops.AddBan(r.Context(), actor(r), in.CIDR, in.Reason, time.Duration(in.Seconds)*time.Second)
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) removeBan(w http.ResponseWriter, r *http.Request) error {
	if err := empty(r); err != nil {
		return err
	}
	if err := s.cfg.Ops.RemoveBan(r.Context(), actor(r), r.PathValue("id")); err != nil {
		return err
	}
	return done(w)
}

type allowEntry struct {
	CIDR string `json:"cidr"`
	Note string `json:"note"`
}

func (s *Server) allowlist(w http.ResponseWriter, r *http.Request) error {
	v, err := s.cfg.Ops.Allowlist(r.Context(), actor(r))
	if err != nil {
		return err
	}
	out := []allowEntry{}
	for _, e := range v {
		out = append(out, allowEntry{e.CIDR, e.Note})
	}
	return list(w, out)
}
