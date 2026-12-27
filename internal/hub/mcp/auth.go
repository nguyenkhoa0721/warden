package mcp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"warden/internal/hub/ops"
	"warden/internal/hub/store"
)

const (
	maxTokenTTL        = 15 * time.Minute
	maxTokensPerClient = 8
	maxTokens          = 1024
	maxTokenBody       = 4 << 10
)

// grant is what one access token stands for. Only the token's hash is kept.
type grant struct {
	clientID    string
	fingerprint [32]byte // of the client when the token was issued
	level       string
	actTools    []string
	audience    string
	expires     time.Time
}

// tokens holds live grants by token hash, in memory only: a restart revokes all.
type tokens struct {
	mu     sync.Mutex
	grants map[[32]byte]grant
	// epoch and revoked let an issue that raced a revocation notice it.
	epoch uint64
}

func (t *tokens) generation() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.epoch
}

// add stores a grant unless anything was revoked since generation.
func (t *tokens) add(generation uint64, token string, g grant, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.epoch != generation {
		return false
	}
	var oldest, mine [32]byte
	var oldestAt, mineAt time.Time
	n := 0
	for k, v := range t.grants {
		if !now.Before(v.expires) {
			delete(t.grants, k)
			continue
		}
		if oldestAt.IsZero() || v.expires.Before(oldestAt) {
			oldest, oldestAt = k, v.expires
		}
		if v.clientID == g.clientID {
			n++
			if mineAt.IsZero() || v.expires.Before(mineAt) {
				mine, mineAt = k, v.expires
			}
		}
	}
	if n >= maxTokensPerClient {
		delete(t.grants, mine)
	} else if len(t.grants) >= maxTokens {
		delete(t.grants, oldest)
	}
	t.grants[sha256.Sum256([]byte(token))] = g
	return true
}

func (t *tokens) get(token string) (grant, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	g, ok := t.grants[sha256.Sum256([]byte(token))]
	return g, ok
}

// revoke drops every grant of a client, or all grants when clientID is empty.
func (t *tokens) revoke(clientID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.epoch++
	for k, v := range t.grants {
		if clientID == "" || v.clientID == clientID {
			delete(t.grants, k)
		}
	}
}

func fingerprint(c store.AIClient) [32]byte {
	tools, servers := slices.Sorted(slices.Values(c.Tools)), slices.Sorted(slices.Values(c.ServerIDs))
	raw, _ := json.Marshal([]any{c.Name, c.Level, tools, servers})
	return sha256.Sum256(raw)
}

// RevokeClient ends every token of a client. Call it after the client was
// disabled, changed or deleted.
func (s *Server) RevokeClient(id string) {
	if id != "" {
		s.tokens.revoke(id)
	}
}

// RevokeAll ends every token. Call it when the owner disables all AI.
func (s *Server) RevokeAll() { s.tokens.revoke("") }

var errUnauthenticated = errors.New("unauthenticated")

// authenticate turns a bearer token into the actor it may act as. The client is
// read again on every request, so a change or a kill switch takes effect even if
// nobody called RevokeClient.
func (s *Server) authenticate(r *http.Request) (ops.Actor, error) {
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "bearer") || token == "" || len(token) > 200 {
		return ops.Actor{}, errUnauthenticated
	}
	g, ok := s.tokens.get(token)
	if !ok || g.audience != s.resource || !s.now().Before(g.expires) {
		return ops.Actor{}, errUnauthenticated
	}
	c, err := s.cfg.Clients.AIClient(r.Context(), g.clientID)
	if errors.Is(err, store.ErrNotFound) || err == nil && (!c.Enabled || fingerprint(c) != g.fingerprint) {
		s.tokens.revoke(g.clientID)
		s.forget(g.clientID)
		return ops.Actor{}, errUnauthenticated
	}
	if err != nil {
		return ops.Actor{}, err
	}
	return narrow(c, g), nil
}

// narrow is the client limited to what the token was granted.
func narrow(c store.AIClient, g grant) ops.Actor {
	a := ops.AIActor(c)
	a.Level = g.level
	a.Tools = slices.DeleteFunc(slices.Clone(c.Tools), func(name string) bool {
		return isAct(name) && !slices.Contains(g.actTools, name)
	})
	// An empty list means every read and propose tool, so a list that narrowing
	// emptied must not become one.
	if len(c.Tools) > 0 && len(a.Tools) == 0 {
		a.Tools = []string{"_none"}
	}
	return a
}

var levelRank = map[string]int{store.AIRead: 1, store.AIPropose: 2, store.AIAct: 3}

// scopes works out what a token gets from what was asked for. Asking for
// nothing gets everything the client has; asking never adds anything.
func scopes(c store.AIClient, requested string) (level string, actTools, granted []string, ok bool) {
	var allowed []string
	for _, l := range []string{store.AIRead, store.AIPropose} {
		if levelRank[c.Level] >= levelRank[l] {
			allowed = append(allowed, l)
		}
	}
	if c.Level == store.AIAct {
		for _, t := range catalogue {
			if t.level == store.AIAct && slices.Contains(c.Tools, t.name) {
				allowed = append(allowed, "act:"+t.name)
			}
		}
	}
	asked := strings.Fields(requested)
	for _, scope := range allowed {
		if len(asked) == 0 || slices.Contains(asked, scope) {
			granted = append(granted, scope)
		}
	}
	for _, scope := range granted {
		l := scope
		if name, isAct := strings.CutPrefix(scope, "act:"); isAct {
			l, actTools = store.AIAct, append(actTools, name)
		}
		if levelRank[l] > levelRank[level] {
			level = l
		}
	}
	// A client at level act without any act tool keeps its level when it asked
	// for no particular scope.
	if len(asked) == 0 && levelRank[c.Level] > 0 {
		level = c.Level
	}
	return level, actTools, granted, level != ""
}

type tokenError struct {
	Error       string `json:"error"`
	Description string `json:"error_description,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// token is the OAuth 2.1 client credentials endpoint.
func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	fail := func(status int, code, description string) {
		writeJSON(w, status, tokenError{code, description})
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		fail(http.StatusMethodNotAllowed, "invalid_request", "use POST")
		return
	}
	if !s.tokenLimits.get(remoteAddr(r).String()).AllowN(s.now(), 1) {
		w.Header().Set("Retry-After", "5")
		fail(http.StatusTooManyRequests, "temporarily_unavailable", "rate limited")
		return
	}
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxTokenBody))
	if err != nil {
		fail(http.StatusRequestEntityTooLarge, "invalid_request", "body too large")
		return
	}
	form, err := url.ParseQuery(string(body))
	// Secrets in a URL end up in logs, so none is read from there.
	if err != nil || media != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" {
		fail(http.StatusBadRequest, "invalid_request", "send a form-encoded body and no query")
		return
	}
	for _, v := range form {
		if len(v) > 1 {
			fail(http.StatusBadRequest, "invalid_request", "a parameter is repeated")
			return
		}
	}
	id, secret, basic := r.BasicAuth()
	if basic {
		var e1, e2 error
		id, e1 = url.QueryUnescape(id)
		secret, e2 = url.QueryUnescape(secret)
		if e1 != nil || e2 != nil || form.Has("client_secret") || form.Has("client_id") && form.Get("client_id") != id {
			fail(http.StatusBadRequest, "invalid_request", "use one way to authenticate")
			return
		}
	} else {
		id, secret = form.Get("client_id"), form.Get("client_secret")
	}
	if form.Get("grant_type") != "client_credentials" {
		fail(http.StatusBadRequest, "unsupported_grant_type", "")
		return
	}
	if res := form.Get("resource"); res != "" && res != s.resource {
		fail(http.StatusBadRequest, "invalid_target", "unknown resource")
		return
	}
	generation := s.tokens.generation()
	ctx, cancel := context.WithTimeout(r.Context(), s.limits.Timeout)
	defer cancel()
	var client store.AIClient
	if id == "" || secret == "" || len(id) > 100 || len(secret) > 200 {
		err = store.ErrNotFound
	} else {
		client, err = s.cfg.Clients.AuthenticateAIClient(ctx, id, secret)
	}
	if errors.Is(err, store.ErrNotFound) {
		if basic {
			w.Header().Set("WWW-Authenticate", `Basic realm="warden"`)
		}
		fail(http.StatusUnauthorized, "invalid_client", "")
		return
	}
	if err != nil {
		s.log.Error("authenticate ai client", "error", err)
		fail(http.StatusServiceUnavailable, "temporarily_unavailable", "")
		return
	}
	level, actTools, granted, ok := scopes(client, form.Get("scope"))
	if !ok {
		fail(http.StatusBadRequest, "invalid_scope", "")
		return
	}
	raw := make([]byte, 32)
	rand.Read(raw)
	token := base64.RawURLEncoding.EncodeToString(raw)
	now := s.now()
	if !s.tokens.add(generation, token, grant{clientID: client.ID, fingerprint: fingerprint(client), level: level,
		actTools: actTools, audience: s.resource, expires: now.Add(s.limits.TokenTTL)}, now) {
		fail(http.StatusServiceUnavailable, "temporarily_unavailable", "try again")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"access_token": token, "token_type": "Bearer",
		"expires_in": int(s.limits.TokenTTL / time.Second), "scope": strings.Join(granted, " ")})
}
