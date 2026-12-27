package api

import (
	"errors"
	"net/http"

	"warden/internal/hub/ops"
)

func (s *Server) aiChanged(clientID string) {
	if s.cfg.AIChanged != nil {
		s.cfg.AIChanged(clientID)
	}
}

func (s *Server) proposals(w http.ResponseWriter, r *http.Request) error {
	p, err := pageRequest(r)
	if err != nil {
		return err
	}
	v, err := s.cfg.Ops.Proposals(r.Context(), actor(r), r.URL.Query().Get("status"), p)
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) rejectProposal(w http.ResponseWriter, r *http.Request) error {
	if err := empty(r); err != nil {
		return err
	}
	if err := s.cfg.Ops.RejectProposal(r.Context(), actor(r), r.PathValue("id")); err != nil {
		return err
	}
	return done(w)
}

func (s *Server) completeProposal(w http.ResponseWriter, r *http.Request) error {
	if err := empty(r); err != nil {
		return err
	}
	if err := s.cfg.Ops.CompleteProposal(r.Context(), actor(r), r.PathValue("id")); err != nil {
		return err
	}
	return done(w)
}

func (s *Server) aiClients(w http.ResponseWriter, r *http.Request) error {
	v, err := s.cfg.Ops.AIClients(r.Context(), actor(r))
	if err != nil {
		return err
	}
	return list(w, v)
}

type aiClientBody struct {
	Name      *string   `json:"name"`
	Level     *string   `json:"level"`
	Tools     *[]string `json:"tools"`
	ServerIDs *[]string `json:"server_ids"`
	Enabled   *bool     `json:"enabled"`
}

func (b aiClientBody) apply(c *ops.AIClient) {
	if b.Name != nil {
		c.Name = *b.Name
	}
	if b.Level != nil {
		c.Level = *b.Level
	}
	if b.Tools != nil {
		c.Tools = *b.Tools
	}
	if b.ServerIDs != nil {
		c.ServerIDs = *b.ServerIDs
	}
	if b.Enabled != nil {
		c.Enabled = *b.Enabled
	}
}

// confirmed decodes a change that needs the passkey and runs the step-up. It
// reports false when the request has already been answered.
func (s *Server) confirmed(w http.ResponseWriter, r *http.Request, v any) (bool, error) {
	body, err := readBody(r)
	if err != nil {
		return false, err
	}
	// Refuse what cannot be read before asking for a passkey.
	if err := parse(body, v); err != nil {
		return false, err
	}
	return s.stepUp(w, r, body)
}

func (s *Server) addAIClient(w http.ResponseWriter, r *http.Request) error {
	var in aiClientBody
	if proceed, err := s.confirmed(w, r, &in); !proceed {
		return err
	}
	c := ops.AIClient{Enabled: true}
	in.apply(&c)
	created, secret, err := s.cfg.Ops.CreateAIClient(r.Context(), actor(r), c)
	if err != nil {
		return err
	}
	return ok(w, struct {
		ops.AIClient
		Secret string `json:"secret"`
	}{created, secret})
}

func (s *Server) updateAIClient(w http.ResponseWriter, r *http.Request) error {
	var in aiClientBody
	if proceed, err := s.confirmed(w, r, &in); !proceed {
		return err
	}
	all, err := s.cfg.Ops.AIClients(r.Context(), actor(r))
	if err != nil {
		return err
	}
	for _, c := range all {
		if c.ID != r.PathValue("id") {
			continue
		}
		in.apply(&c)
		if err := s.cfg.Ops.UpdateAIClient(r.Context(), actor(r), c); err != nil {
			return err
		}
		s.aiChanged(c.ID)
		return done(w)
	}
	return ops.ErrNotFound
}

func (s *Server) deleteAIClient(w http.ResponseWriter, r *http.Request) error {
	var in struct{}
	if proceed, err := s.confirmed(w, r, &in); !proceed {
		return err
	}
	if err := s.cfg.Ops.DeleteAIClient(r.Context(), actor(r), r.PathValue("id")); err != nil {
		return err
	}
	s.aiChanged(r.PathValue("id"))
	return done(w)
}

func (s *Server) aiCalls(w http.ResponseWriter, r *http.Request) error {
	p, err := pageRequest(r)
	if err != nil {
		return err
	}
	v, err := s.cfg.Ops.AICalls(r.Context(), actor(r), p)
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) disableAI(w http.ResponseWriter, r *http.Request) error {
	if err := empty(r); err != nil {
		return err
	}
	err := s.cfg.Ops.DisableAllAI(r.Context(), actor(r))
	// Tokens end even when not every client could be switched off; only a
	// refusal to do anything leaves them.
	if !errors.Is(err, ops.ErrForbidden) && !errors.Is(err, ops.ErrStandby) {
		s.aiChanged("")
	}
	if err != nil {
		return err
	}
	return done(w)
}
