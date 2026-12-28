package ops

import (
	"context"
	"errors"
	"io/fs"
	"time"

	"warden/internal/hub/auth"
	"warden/internal/hub/store"
)

// Recordings reads the kept terminal sessions; *terminal.Recorder satisfies it.
type Recordings interface {
	// Sizes is the bytes of each recording on disk, by session ID.
	Sizes() (map[string]int64, error)
	// Cast is one recording as asciicast v2.
	Cast(role auth.Role, id string, startedAt time.Time) ([]byte, error)
}

// TerminalRecording is one recorded session.
type TerminalRecording struct {
	ID         string    `json:"id"`
	ServerID   string    `json:"server_id"`
	ServerName string    `json:"server_name"`
	Login      string    `json:"login"`
	Actor      string    `json:"actor"`
	StartedAt  time.Time `json:"started_at"`
	SizeBytes  int64     `json:"size_bytes"`
}

// TerminalCast is what a recorded session showed.
type TerminalCast struct {
	ID   string `json:"id"`
	Cast string `json:"cast"`
}

const (
	maxRecordingsListed = 500
	// Sessions without a recording are passed over, this many pages at most.
	maxSessionPages = 50
)

// recordings authorizes a read. It needs a hub that can write, as every read
// is audited and one that cannot be recorded is refused.
func (s *Service) recordings(ctx context.Context, a Actor) error {
	if err := s.change(ctx, a, store.RoleOwner); err != nil {
		return err
	}
	if s.cfg.Recordings == nil {
		return unavailable("This hub keeps no terminal recordings")
	}
	return nil
}

// TerminalRecordings lists the recorded sessions, newest first.
func (s *Service) TerminalRecordings(ctx context.Context, a Actor) ([]TerminalRecording, error) {
	if err := s.recordings(ctx, a); err != nil {
		return nil, err
	}
	sizes, err := s.cfg.Recordings.Sizes()
	if err != nil {
		return nil, errors.Join(unavailable("The recordings cannot be read"), err)
	}
	out := []TerminalRecording{}
	servers, users := map[string]string{}, map[string]string{}
	page := store.PageRequest{Limit: store.MaxLimit}
	for range maxSessionPages {
		sessions, err := s.store.TerminalSessions(ctx, page)
		if err != nil {
			return nil, lookup(err)
		}
		for _, v := range sessions.Items {
			size, recorded := sizes[v.ID]
			if !recorded || len(out) >= maxRecordingsListed {
				continue
			}
			// A removed server or person leaves its ID as the name.
			name := func(known map[string]string, id string, read func() (string, error)) (string, error) {
				if n, ok := known[id]; ok {
					return n, nil
				}
				n, err := read()
				if errors.Is(err, store.ErrNotFound) {
					n, err = id, nil
				}
				known[id] = n
				return n, err
			}
			server, err := name(servers, v.ServerID, func() (string, error) {
				x, err := s.store.Server(ctx, v.ServerID)
				return x.Name, err
			})
			if err != nil {
				return nil, lookup(err)
			}
			person, err := name(users, v.UserID, func() (string, error) {
				x, err := s.store.User(ctx, v.UserID)
				return x.Name, err
			})
			if err != nil {
				return nil, lookup(err)
			}
			out = append(out, TerminalRecording{ID: v.ID, ServerID: v.ServerID, ServerName: server, Login: v.UnixUser,
				Actor: person, StartedAt: v.StartedAt, SizeBytes: size})
		}
		if page.Cursor = sessions.NextCursor; page.Cursor == "" || len(out) >= maxRecordingsListed {
			break
		}
	}
	return out, s.audit(ctx, a, "terminal.recordings.list", "", "")
}

// TerminalRecording returns one recorded session. The read is audited before
// anything is handed out.
func (s *Service) TerminalRecording(ctx context.Context, a Actor, id string) (TerminalCast, error) {
	var none TerminalCast
	if err := s.recordings(ctx, a); err != nil {
		return none, err
	}
	// Only the ID of a session the hub opened names a file.
	v, err := s.store.TerminalSession(ctx, id)
	if err != nil {
		return none, lookup(err)
	}
	if err := s.audit(ctx, a, "terminal.recording.read", v.ServerID, v.ID+" login "+v.UnixUser); err != nil {
		return none, err
	}
	cast, err := s.cfg.Recordings.Cast(auth.Role(a.Role), v.ID, v.StartedAt)
	if errors.Is(err, fs.ErrNotExist) {
		return none, ErrNotFound
	}
	if err != nil {
		s.log.Error("read recording", "terminal_id", v.ID, "error", err)
		return none, unavailable("The recording cannot be read")
	}
	return TerminalCast{ID: v.ID, Cast: string(cast)}, nil
}
