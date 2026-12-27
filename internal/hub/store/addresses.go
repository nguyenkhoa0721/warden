package store

import (
	"context"
	"time"
)

// CountSuccessfulAICalls counts a client's calls of one tool that were carried
// out since a time. Refused ones are logged under the same name and must not
// use up the tool's limit.
func (s *Store) CountSuccessfulAICalls(ctx context.Context, clientID, tool string, since time.Time) (int, error) {
	var n int
	err := s.core.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM ai_calls WHERE client_id = ? AND tool = ? AND at >= ? AND outcome = 'ok'`,
		clientID, tool, ms(since)).Scan(&n)
	return n, wrap("count ai calls", err)
}
