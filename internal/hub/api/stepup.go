package api

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"

	"warden/internal/hub/auth"
	"warden/internal/hub/ops"
)

const (
	headerStepUp    = "X-Warden-Step-Up"
	headerAssertion = "X-Warden-Assertion"
)

func randomID() string {
	var b [16]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// stepUp asks for the passkey before a hub-only change, and checks the answer
// against exactly this method, path and body. It reports whether the change may
// go ahead; when it may not, the request has been answered.
func (s *Server) stepUp(w http.ResponseWriter, r *http.Request, body []byte) (bool, error) {
	if s.cfg.Hub(r.Context()).Standby {
		return false, ops.ErrStandby
	}
	u, _ := auth.UserFrom(r.Context())
	// The action is a short label; the whole request is what gets bound.
	const action = "api.change"
	request := append([]byte(r.Method+" "+r.URL.EscapedPath()+"\n"), body...)

	id, answer := r.Header.Get(headerStepUp), r.Header.Get(headerAssertion)
	if id == "" && answer == "" {
		options, err := s.cfg.Auth.BeginStepUp(r.Context(), u, action, request)
		if err != nil {
			return false, err
		}
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":   errorBody{Code: codeStepUp, Message: "Confirm again with a passkey"},
			"step_up": map[string]any{"id": randomID(), "assertion_options": options},
		})
		return false, nil
	}
	refused := SignInEvent{Kind: SignInStepUpRefused, UserID: u.ID, Name: u.Name, Role: u.Role}
	assertion, err := base64.RawURLEncoding.DecodeString(answer)
	if err != nil || id == "" || len(id) > 100 {
		s.record(r, refused)
		return false, auth.ErrStepUp
	}
	if err := s.cfg.Auth.FinishStepUp(r.Context(), u, action, request, assertion); err != nil {
		if errors.Is(err, auth.ErrStepUp) {
			s.record(r, refused)
		}
		return false, err
	}
	return true, nil
}
