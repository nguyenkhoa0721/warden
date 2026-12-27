package api

import (
	"net/http"

	"warden/internal/hub/ops"
)

func (s *Server) prepareApproval(w http.ResponseWriter, r *http.Request) error {
	var in ops.PrepareRequest
	if err := decode(r, &in); err != nil {
		return err
	}
	v, err := s.cfg.Ops.PrepareApproval(r.Context(), actor(r), in)
	if err != nil {
		return err
	}
	if s.cfg.Prepared != nil {
		s.cfg.Prepared()
	}
	return ok(w, v)
}

func (s *Server) completeApproval(w http.ResponseWriter, r *http.Request) error {
	var in assertionBody
	if err := decode(r, &in); err != nil {
		return err
	}
	who := actor(r)
	who.Addr = info(r.Context()).ip
	who.Session = tokenHash(r)
	v, err := s.cfg.Ops.CompleteApproval(r.Context(), who, r.PathValue("id"), in.Assertion)
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) operations(w http.ResponseWriter, r *http.Request) error {
	p, err := pageRequest(r)
	if err != nil {
		return err
	}
	v, err := s.cfg.Ops.Operations(r.Context(), actor(r), split(r.URL.Query().Get("status")), p)
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) operation(w http.ResponseWriter, r *http.Request) error {
	v, err := s.cfg.Ops.Operation(r.Context(), actor(r), r.PathValue("id"))
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) confirmOperation(w http.ResponseWriter, r *http.Request) error {
	if err := empty(r); err != nil {
		return err
	}
	if err := s.cfg.Ops.ConfirmOperation(r.Context(), actor(r), r.PathValue("id")); err != nil {
		return err
	}
	return done(w)
}

func (s *Server) rollbackOperation(w http.ResponseWriter, r *http.Request) error {
	if err := empty(r); err != nil {
		return err
	}
	if err := s.cfg.Ops.RollbackOperation(r.Context(), actor(r), r.PathValue("id")); err != nil {
		return err
	}
	return done(w)
}
