package api

import (
	"context"
	"net/http"
	"time"

	"warden/internal/hub/ops"
)

func (s *Server) incidents(w http.ResponseWriter, r *http.Request) error {
	p, err := pageRequest(r)
	if err != nil {
		return err
	}
	q := r.URL.Query()
	v, err := s.cfg.Ops.Incidents(r.Context(), actor(r),
		ops.IncidentFilter{Statuses: split(q.Get("status")), Severity: q.Get("severity"), ServerID: q.Get("server_id")}, p)
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) incident(w http.ResponseWriter, r *http.Request) error {
	v, err := s.cfg.Ops.Incident(r.Context(), actor(r), r.PathValue("id"))
	if err != nil {
		return err
	}
	return ok(w, v)
}

func (s *Server) noted(w http.ResponseWriter, r *http.Request, f func(context.Context, ops.Actor, string, string) error) error {
	var in struct {
		Note string `json:"note"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := f(r.Context(), actor(r), r.PathValue("id"), in.Note); err != nil {
		return err
	}
	return done(w)
}

func (s *Server) acknowledge(w http.ResponseWriter, r *http.Request) error {
	return s.noted(w, r, s.cfg.Ops.AcknowledgeIncident)
}

func (s *Server) closeIncident(w http.ResponseWriter, r *http.Request) error {
	return s.noted(w, r, s.cfg.Ops.CloseIncident)
}

func (s *Server) reopenIncident(w http.ResponseWriter, r *http.Request) error {
	return s.noted(w, r, s.cfg.Ops.ReopenIncident)
}

func (s *Server) markMine(w http.ResponseWriter, r *http.Request) error {
	if err := empty(r); err != nil {
		return err
	}
	if err := s.cfg.Ops.MarkMine(r.Context(), actor(r), r.PathValue("id")); err != nil {
		return err
	}
	return done(w)
}

func (s *Server) changes(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	query := ops.ChangeQuery{ServerID: q.Get("server_id"), IncidentID: q.Get("incident_id")}
	if v := q.Get("before"); v != "" {
		at, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return ops.ErrInvalid
		}
		query.Before = at
	}
	minutes, err := atoi(q.Get("minutes"), 0)
	if err != nil || minutes < 0 || minutes > 30*24*60 {
		return ops.ErrInvalid
	}
	query.Window = time.Duration(minutes) * time.Minute
	v, err := s.cfg.Ops.Changes(r.Context(), actor(r), query)
	if err != nil {
		return err
	}
	return list(w, v)
}

func (s *Server) addNote(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Text     string `json:"text"`
		ServerID string `json:"server_id"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := s.cfg.Ops.AddNote(r.Context(), actor(r), in.ServerID, in.Text); err != nil {
		return err
	}
	return done(w)
}
