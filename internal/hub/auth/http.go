package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
)

type userKey struct{}

// UserFrom returns the signed-in user that Require put in the context.
func UserFrom(ctx context.Context) (User, bool) {
	u, ok := ctx.Value(userKey{}).(User)
	return u, ok
}

// SameOrigin reports whether the request says it comes from this hub's pages.
// WebSocket upgrades are GET requests, so their handler must call it itself.
func (a *Authenticator) SameOrigin(r *http.Request) bool {
	origins := r.Header.Values("Origin")
	return len(origins) == 1 && origins[0] == a.origin
}

// CSRF refuses a request that could change something unless it carries
// X-Warden: 1 and this hub's Origin. It applies to signed-out calls too.
func (a *Authenticator) CSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead &&
			(r.Header.Get("X-Warden") != "1" || !a.SameOrigin(r)) {
			writeError(w, http.StatusForbidden, "forbidden", "request did not come from this hub")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Require serves next only to a session whose role is at least min.
func (a *Authenticator) Require(min Role, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, err := a.Authenticate(r.Context(), Token(r))
		switch {
		case errors.Is(err, ErrUnauthenticated):
			writeError(w, http.StatusUnauthorized, "unauthenticated", "sign in first")
		case err != nil:
			writeError(w, http.StatusInternalServerError, "internal", "could not check the session")
		case !u.Role.Allows(min):
			writeError(w, http.StatusForbidden, "forbidden", "your role does not allow this")
		default:
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey{}, u)))
		}
	})
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	// The client going away is the only way this fails.
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": message}})
}
