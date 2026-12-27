package ops

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"warden/internal/core"
	"warden/internal/hub/detect"
	"warden/internal/hub/gateway"
	"warden/internal/hub/store"

	wardenv1 "warden/gen/warden/v1"
)

var severityNames = map[wardenv1.Severity]string{
	wardenv1.Severity_SEVERITY_INFO: "info", wardenv1.Severity_SEVERITY_LOW: "low",
	wardenv1.Severity_SEVERITY_HIGH: "high", wardenv1.Severity_SEVERITY_CRITICAL: "critical",
}

func incidentView(in store.Incident) Incident {
	actions := in.SuggestedActions
	if actions == nil {
		actions = []store.SuggestedAction{}
	}
	return Incident{ID: in.ID, Title: in.Title, Severity: in.Severity, Status: in.Status, Score: in.Score,
		ServerID: in.ServerID, ServerName: in.ServerName, OpenedAt: in.OpenedAt, UpdatedAt: in.UpdatedAt,
		SuggestedActions: actions}
}

func eventView(e store.Event) Event {
	return Event{ID: e.ID, At: e.At, Kind: e.Kind, Severity: severityNames[e.Severity], ServerID: e.ServerID,
		Title: e.Title, Untrusted: untrusted(e)}
}

func untrusted(e store.Event) map[string]string {
	out := map[string]string{}
	for k, v := range e.Attributes {
		out[k] = v
	}
	if e.Subject != "" {
		out["subject"] = e.Subject
	}
	return out
}

func changeViews(list []store.Event, names map[string]string) []Change {
	out := []Change{}
	for _, e := range list {
		out = append(out, Change{ID: e.ID, At: e.At, Kind: e.Kind, Title: e.Title, ServerID: e.ServerID,
			ServerName: names[e.ServerID], Actor: e.Actor, Untrusted: untrusted(e)})
	}
	return out
}

// Incidents lists incidents. A scoped AI client must name one of its servers
// or receives only those of its servers.
func (s *Service) Incidents(ctx context.Context, a Actor, f IncidentFilter, p store.PageRequest) (List[Incident], error) {
	out := List[Incident]{Items: []Incident{}}
	if err := reader(a, "list_incidents"); err != nil {
		return out, err
	}
	if f.ServerID != "" && !a.sees(f.ServerID) {
		return out, ErrNotFound
	}
	page, err := s.store.Incidents(ctx, store.IncidentFilter{Statuses: f.Statuses, Severity: f.Severity, ServerID: f.ServerID}, p)
	if err != nil {
		return out, lookup(err)
	}
	for _, in := range page.Items {
		if a.sees(in.ServerID) {
			out.Items = append(out.Items, incidentView(in))
		}
	}
	out.NextCursor = page.NextCursor
	return out, nil
}

func (s *Service) incident(ctx context.Context, a Actor, id string) (store.Incident, error) {
	in, err := s.store.Incident(ctx, id)
	if err != nil {
		return in, lookup(err)
	}
	if !a.sees(in.ServerID) {
		return store.Incident{}, ErrNotFound
	}
	return in, nil
}

// Incident returns one incident with its timeline.
func (s *Service) Incident(ctx context.Context, a Actor, id string) (IncidentDetail, error) {
	out := IncidentDetail{Timeline: []Event{}}
	if err := reader(a, "get_incident"); err != nil {
		return out, err
	}
	in, err := s.incident(ctx, a, id)
	if err != nil {
		return out, err
	}
	out.Incident = incidentView(in)
	events, err := s.store.IncidentTimeline(ctx, id)
	if err != nil {
		return out, lookup(err)
	}
	for _, e := range events {
		out.Timeline = append(out.Timeline, eventView(e))
	}
	return out, nil
}

func (s *Service) incidentChange(ctx context.Context, a Actor, id, note, action string,
	apply func(context.Context, string, string, string) error) error {
	in, err := s.incident(ctx, a, id)
	if err != nil {
		return err
	}
	if err := apply(ctx, id, a.label(), clean(note, 1000)); err != nil {
		return lookup(err)
	}
	s.changed("incident", id)
	return s.audit(ctx, a, action, id, in.ServerID+" "+note)
}

// AcknowledgeIncident records that someone has seen an incident. An AI client
// at level act may do it; it neither closes nor lowers anything.
func (s *Service) AcknowledgeIncident(ctx context.Context, a Actor, id, note string) error {
	if a.Kind == KindAI {
		if err := s.act(ctx, a, "acknowledge_incident"); err != nil {
			return err
		}
		if _, err := s.incident(ctx, a, id); err != nil {
			return err
		}
		if err := s.quota(ctx, a, "acknowledge_incident", 60, id); err != nil {
			return err
		}
	} else if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return err
	}
	return s.incidentChange(ctx, a, id, note, "incident.acknowledge", s.store.AcknowledgeIncident)
}

// CloseIncident closes an incident.
func (s *Service) CloseIncident(ctx context.Context, a Actor, id, note string) error {
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return err
	}
	in, err := s.incident(ctx, a, id)
	if err != nil {
		return err
	}
	if err := s.incidentChange(ctx, a, id, note, "incident.close", s.store.CloseIncident); err != nil {
		return err
	}
	s.gw.CloseIncident(in.ServerID, id)
	return nil
}

// ReopenIncident opens it again.
func (s *Service) ReopenIncident(ctx context.Context, a Actor, id, note string) error {
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return err
	}
	return s.incidentChange(ctx, a, id, note, "incident.reopen", s.store.ReopenIncident)
}

// MarkMine is "this was me": the event's source, or what it changed, becomes
// known.
func (s *Service) MarkMine(ctx context.Context, a Actor, eventID string) error {
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return err
	}
	e, err := s.store.Event(ctx, eventID)
	if err != nil {
		return lookup(err)
	}
	// Anyone on the server could have written such an event, to have a
	// stranger's address remembered as a friend's.
	if !detect.Teaches(&wardenv1.Event{Kind: e.Kind, Attributes: e.Attributes}) {
		return conflict("This event is not reliable enough to learn from")
	}
	switch {
	case e.Kind == core.EventLoginSucceeded:
		ip, fingerprint := gateway.LoginSources(e.ServerID, e.Attributes)
		for _, src := range []store.LoginSource{ip, fingerprint} {
			if src.Value == "" {
				continue
			}
			if err := s.gw.Vouch(ctx, src); err != nil {
				return lookup(err)
			}
		}
		if err := s.gw.LearnHour(ctx, e.ServerID, e.Attributes[core.AttrUser], e.At); err != nil {
			return lookup(err)
		}
	case gateway.BaselineKind(e.Kind) != "":
		kind := gateway.BaselineKind(e.Kind)
		key, value := e.Subject, ""
		switch kind {
		case store.BaselineFile:
			key, value = e.Attributes[core.AttrPath], e.Attributes[core.AttrSHA256]
		case store.BaselinePort:
			key = e.Attributes[core.AttrProtocol] + "/" + e.Attributes[core.AttrPort]
		}
		if key == "" {
			return invalid("This event has nothing to learn from")
		}
		items, err := s.store.Baseline(ctx, e.ServerID, kind)
		if err != nil {
			return lookup(err)
		}
		items = slices.DeleteFunc(items, func(i store.BaselineItem) bool { return i.Key == key })
		items = append(items, store.BaselineItem{Key: key, Value: value, ApprovedAt: s.now()})
		if err := s.store.SetBaseline(ctx, e.ServerID, kind, items); err != nil {
			return lookup(err)
		}
	default:
		return invalid("This event cannot be learned from")
	}
	return s.audit(ctx, a, "event.mine", eventID, e.ServerID+" "+e.Kind)
}

// Changes returns the change timeline.
func (s *Service) Changes(ctx context.Context, a Actor, q ChangeQuery) ([]Change, error) {
	list, err := s.visible(ctx, a, "list_changes")
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, v := range list {
		names[v.ID] = v.Name
	}
	if q.ServerID != "" && !a.sees(q.ServerID) {
		return nil, ErrNotFound
	}
	if q.Window <= 0 || q.Window > 30*24*time.Hour {
		q.Window = time.Hour
	}
	if q.Before.IsZero() {
		q.Before = s.now()
	}
	var incident store.Incident
	if q.IncidentID != "" {
		if incident, err = s.incident(ctx, a, q.IncidentID); err != nil {
			return nil, err
		}
		q.Before, q.ServerID = incident.OpenedAt.Add(time.Minute), ""
	}
	page, err := s.store.Changes(ctx, store.EventFilter{ServerID: q.ServerID, Since: q.Before.Add(-q.Window), Until: q.Before},
		store.PageRequest{Limit: store.MaxLimit})
	if err != nil {
		return nil, lookup(err)
	}
	events := slices.DeleteFunc(page.Items, func(e store.Event) bool { return a.scoped() && (e.ServerID == "" || !a.sees(e.ServerID)) })
	out := changeViews(events, names)
	if q.IncidentID == "" {
		return out, nil
	}
	var candidates []detect.Change
	byID := map[string]Change{}
	for _, c := range out {
		byID[c.ID] = c
		candidates = append(candidates, detect.Change{ID: c.ID, At: c.At, Kind: c.Kind, Title: c.Title,
			ServerID: c.ServerID, ServerName: c.ServerName, Actor: c.Actor})
	}
	ranked := detect.ImportantChanges(detect.Reference{At: incident.OpenedAt, ServerID: incident.ServerID}, candidates)
	sorted := []Change{}
	for _, r := range ranked {
		sorted = append(sorted, byID[r.ID])
		delete(byID, r.ID)
	}
	// What the ranking leaves out still belongs to the window.
	for _, c := range out {
		if _, ok := byID[c.ID]; ok {
			sorted = append(sorted, c)
		}
	}
	return sorted, nil
}

// AddNote writes a note on the change timeline.
func (s *Service) AddNote(ctx context.Context, a Actor, serverID, text string) error {
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return err
	}
	text = clean(strings.TrimSpace(text), 500)
	if text == "" {
		return ErrInvalid
	}
	if serverID != "" {
		if _, err := s.store.Server(ctx, serverID); err != nil {
			return lookup(err)
		}
	}
	_, err := s.store.InsertEvents(ctx, []store.Event{{ID: store.NewID(), At: s.now(), ReceivedAt: s.now(),
		ServerID: serverID, Kind: core.EventNote, Severity: wardenv1.Severity_SEVERITY_INFO, Title: text, Actor: a.label()}})
	if err != nil {
		return errors.Join(lookup(err))
	}
	return s.audit(ctx, a, "change.note", serverID, text)
}
