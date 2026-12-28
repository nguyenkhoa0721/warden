package api

import (
	"net/http"
	"strings"
	"time"

	"warden/internal/hub/ops"
)

func (s *Server) overview(w http.ResponseWriter, r *http.Request) error {
	v, err := s.cfg.Ops.Overview(r.Context(), actor(r))
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) servers(w http.ResponseWriter, r *http.Request) error {
	v, err := s.cfg.Ops.Servers(r.Context(), actor(r))
	if err != nil {
		return err
	}
	return list(w, v)
}

func (s *Server) addServer(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Name     string   `json:"name"`
		GroupIDs []string `json:"group_ids"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	v, err := s.cfg.Ops.AddServer(r.Context(), actor(r), in.Name, in.GroupIDs)
	if err != nil {
		return err
	}
	if s.cfg.EnrollAddr != "" {
		v.InstallCommand += " --enroll-addr " + s.cfg.EnrollAddr
	}
	return ok(w, v)
}

func (s *Server) server(w http.ResponseWriter, r *http.Request) error {
	v, err := s.cfg.Ops.Server(r.Context(), actor(r), r.PathValue("id"))
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) updateServer(w http.ResponseWriter, r *http.Request) error {
	body, err := readBody(r)
	if err != nil {
		return err
	}
	var in ops.ServerPatch
	if err := parse(body, &in); err != nil {
		return err
	}
	needed, err := s.cfg.Ops.UpdateNeedsPasskey(r.Context(), r.PathValue("id"), in)
	if err != nil {
		return err
	}
	if needed {
		if proceed, err := s.stepUp(w, r, body); !proceed {
			return err
		}
	}
	if err := s.cfg.Ops.UpdateServer(r.Context(), actor(r), r.PathValue("id"), in); err != nil {
		return err
	}
	return done(w)
}

func (s *Server) deleteServer(w http.ResponseWriter, r *http.Request) error {
	if err := empty(r); err != nil {
		return err
	}
	// Forgetting a server ends what the hub can see and do about it.
	if proceed, err := s.stepUp(w, r, nil); !proceed {
		return err
	}
	if err := s.cfg.Ops.DeleteServer(r.Context(), actor(r), r.PathValue("id")); err != nil {
		return err
	}
	return done(w)
}

var ranges = map[string]time.Duration{"": time.Hour, "1h": time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) error {
	span, known := ranges[r.URL.Query().Get("range")]
	if !known {
		return ops.ErrInvalid
	}
	v, err := s.cfg.Ops.ServerMetrics(r.Context(), actor(r), r.PathValue("id"), span)
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) containers(w http.ResponseWriter, r *http.Request) error {
	v, err := s.cfg.Ops.Containers(r.Context(), actor(r), r.PathValue("id"))
	if err != nil {
		return err
	}
	return list(w, v)
}

func (s *Server) processes(w http.ResponseWriter, r *http.Request) error {
	v, err := s.cfg.Ops.Processes(r.Context(), actor(r), r.PathValue("id"))
	if err != nil {
		return err
	}
	return list(w, v)
}

func (s *Server) logins(w http.ResponseWriter, r *http.Request) error {
	p, err := pageRequest(r)
	if err != nil {
		return err
	}
	v, err := s.cfg.Ops.Logins(r.Context(), actor(r), r.PathValue("id"), p)
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) files(w http.ResponseWriter, r *http.Request) error {
	p, err := pageRequest(r)
	if err != nil {
		return err
	}
	v, err := s.cfg.Ops.Files(r.Context(), actor(r), r.PathValue("id"), p)
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) jobs(w http.ResponseWriter, r *http.Request) error {
	p, err := pageRequest(r)
	if err != nil {
		return err
	}
	v, err := s.cfg.Ops.Jobs(r.Context(), actor(r), r.PathValue("id"), p)
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) startCheck(w http.ResponseWriter, r *http.Request) error {
	if err := empty(r); err != nil {
		return err
	}
	id, err := s.cfg.Ops.StartCheck(r.Context(), actor(r), r.PathValue("id"), r.PathValue("name"))
	if err != nil {
		return err
	}
	return ok(w, map[string]string{"operation_id": id})
}

func (s *Server) check(w http.ResponseWriter, r *http.Request) error {
	v, err := s.cfg.Ops.Check(r.Context(), actor(r), r.PathValue("id"), r.PathValue("name"))
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) groups(w http.ResponseWriter, r *http.Request) error {
	v, err := s.cfg.Ops.Groups(r.Context(), actor(r))
	if err != nil {
		return err
	}
	return list(w, v)
}

type groupBody struct {
	Name      *string   `json:"name"`
	ServerIDs *[]string `json:"server_ids"`
}

func (s *Server) addGroup(w http.ResponseWriter, r *http.Request) error {
	var in groupBody
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.Name == nil {
		return ops.ErrInvalid
	}
	g, err := s.cfg.Ops.CreateGroup(r.Context(), actor(r), *in.Name)
	if err != nil {
		return err
	}
	if in.ServerIDs != nil && len(*in.ServerIDs) > 0 {
		if err := s.cfg.Ops.UpdateGroup(r.Context(), actor(r), g.ID, nil, in.ServerIDs); err != nil {
			return err
		}
		g.ServerIDs = *in.ServerIDs
	}
	return ok(w, g)
}

func (s *Server) updateGroup(w http.ResponseWriter, r *http.Request) error {
	body, err := readBody(r)
	if err != nil {
		return err
	}
	var in groupBody
	if err := parse(body, &in); err != nil {
		return err
	}
	if in.ServerIDs != nil {
		needed, err := s.cfg.Ops.GroupNeedsPasskey(r.Context(), r.PathValue("id"), *in.ServerIDs)
		if err != nil {
			return err
		}
		if needed {
			if proceed, err := s.stepUp(w, r, body); !proceed {
				return err
			}
		}
	}
	if err := s.cfg.Ops.UpdateGroup(r.Context(), actor(r), r.PathValue("id"), in.Name, in.ServerIDs); err != nil {
		return err
	}
	return done(w)
}

func (s *Server) deleteGroup(w http.ResponseWriter, r *http.Request) error {
	if err := empty(r); err != nil {
		return err
	}
	if err := s.cfg.Ops.DeleteGroup(r.Context(), actor(r), r.PathValue("id")); err != nil {
		return err
	}
	return done(w)
}

func split(v string) []string {
	if v == "" {
		return nil
	}
	return strings.SplitN(v, ",", 10)
}
