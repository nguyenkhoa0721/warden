package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"warden/internal/hub/auth"
	"warden/internal/hub/ops"
	"warden/internal/hub/store"
	"warden/internal/signer"
)

const (
	codeInternal    = "internal"
	codeStepUp      = "step_up_required"
	codeUnauth      = "unauthenticated"
	internalMessage = "internal error in the hub"
)

type errorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Reason  string `json:"reason,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	// The client going away is the only way this fails: every value here encodes.
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]errorBody{"error": {Code: code, Message: message}})
}

func ok(w http.ResponseWriter, v any) error {
	writeJSON(w, http.StatusOK, v)
	return nil
}

func done(w http.ResponseWriter) error {
	w.WriteHeader(http.StatusNoContent)
	return nil
}

type page struct {
	Items      any    `json:"items"`
	NextCursor string `json:"next_cursor,omitempty"`
}

// list wraps a slice in the envelope of every list.
func list[T any](w http.ResponseWriter, items []T) error {
	if items == nil {
		items = []T{}
	}
	return ok(w, page{Items: items})
}

var statusOf = map[string]int{
	ops.CodeInvalid:     http.StatusBadRequest,
	ops.CodeForbidden:   http.StatusForbidden,
	ops.CodeNotFound:    http.StatusNotFound,
	ops.CodeConflict:    http.StatusConflict,
	ops.CodeRateLimited: http.StatusTooManyRequests,
	ops.CodeStandby:     http.StatusConflict,
	ops.CodeUnavailable: http.StatusServiceUnavailable,
}

func refusal(code, message string) error { return &ops.Error{Code: code, Message: message} }

// translate turns what auth, the store and the signer refuse into the
// documented errors. Anything else stays internal.
func translate(err error) *ops.Error {
	var refused *ops.Error
	if errors.As(err, &refused) {
		return refused
	}
	switch {
	case errors.Is(err, auth.ErrLogin):
		return &ops.Error{Code: codeUnauth, Message: "Sign-in was refused"}
	case errors.Is(err, auth.ErrRateLimited), errors.Is(err, signer.ErrRateLimited):
		return ops.ErrRateLimited
	case errors.Is(err, auth.ErrStepUp):
		return &ops.Error{Code: ops.CodeForbidden, Message: "Passkey confirmation was refused"}
	case errors.Is(err, signer.ErrSetup):
		return &ops.Error{Code: ops.CodeForbidden, Message: "Setup code is wrong or has expired"}
	case errors.Is(err, signer.ErrRecovery):
		return &ops.Error{Code: ops.CodeForbidden, Message: "Recovery code is wrong"}
	case errors.Is(err, signer.ErrCeremony), errors.Is(err, signer.ErrRegistration), errors.Is(err, signer.ErrInvalid):
		return &ops.Error{Code: ops.CodeInvalid, Message: "Passkey registration was not accepted, start again"}
	case errors.Is(err, store.ErrReadOnly):
		return ops.ErrStandby
	case errors.Is(err, store.ErrNotFound):
		return ops.ErrNotFound
	}
	return nil
}

// fail answers in the documented shape. Internal details go to the log only.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	if e := translate(err); e != nil {
		status := statusOf[e.Code]
		if e.Code == codeUnauth {
			status = http.StatusUnauthorized
		}
		if status == 0 {
			status = http.StatusBadRequest
		}
		writeJSON(w, status, map[string]errorBody{"error": {e.Code, e.Message, e.Reason}})
		return
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, ops.CodeInvalid, "request is too large")
		return
	}
	s.log.Error("request failed", "request_id", info(r.Context()).id, "route", r.Pattern, "error", err)
	writeError(w, http.StatusInternalServerError, codeInternal, internalMessage)
}

// readBody returns the whole body, within the route's limit.
func readBody(r *http.Request) ([]byte, error) {
	b, err := io.ReadAll(r.Body)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return nil, err
	}
	if err != nil {
		return nil, ops.ErrInvalid
	}
	return b, nil
}

// parse reads one JSON value, refusing unknown fields and trailing data. An
// empty body is an empty object.
func parse(body []byte, v any) error {
	if len(body) == 0 {
		return nil
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return ops.ErrInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return ops.ErrInvalid
	}
	return nil
}

func decode(r *http.Request, v any) error {
	b, err := readBody(r)
	if err != nil {
		return err
	}
	return parse(b, v)
}

// empty refuses a body that says anything.
func empty(r *http.Request) error { return decode(r, &struct{}{}) }

func pageRequest(r *http.Request) (store.PageRequest, error) {
	q := r.URL.Query()
	limit, err := atoi(q.Get("limit"), 0)
	if err != nil || limit < 0 || len(q.Get("cursor")) > 500 {
		return store.PageRequest{}, ops.ErrInvalid
	}
	return store.PageRequest{Limit: min(limit, store.MaxLimit), Cursor: q.Get("cursor")}, nil
}
