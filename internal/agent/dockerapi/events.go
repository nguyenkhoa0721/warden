package dockerapi

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	maxEventBytes  = 256 << 10
	maxDetailBytes = 512
	minBackoff     = 500 * time.Millisecond
	maxBackoff     = 30 * time.Second
)

// Event is one container event.
type Event struct {
	// Action is the verb: "create", "start", "die", "stop", "pause",
	// "unpause", "destroy", "exec_create", "health_status", ...
	Action string
	// Detail is what Docker put after "action: ", at most 512 bytes. For
	// exec actions it is a command line and may hold secrets.
	Detail string
	ID     string
	// Attributes holds "name", "image" and the container's labels.
	Attributes map[string]string
	At         time.Time
}

// Events delivers container events to out until ctx ends, and returns
// ctx.Err(). It reconnects with a growing delay when the stream breaks or
// Docker is absent, and asks for what happened since the last event it
// delivered, so a short gap loses nothing that Docker still remembers (its
// buffer is small, so after a long gap the caller should list containers
// again). onError, if not nil, is told why each connection ended; it must not
// block.
//
// The call blocks: the caller owns the goroutine. A slow reader of out stalls
// the stream rather than growing memory.
func (c *Client) Events(ctx context.Context, out chan<- Event, onError func(error)) error {
	since := time.Now()
	delay := minBackoff
	for {
		delivered, err := c.stream(ctx, &since, out)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if onError != nil && err != nil {
			onError(err)
		}
		if delivered {
			delay = minBackoff
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		delay = min(delay*2, maxBackoff)
	}
}

func (c *Client) stream(ctx context.Context, since *time.Time, out chan<- Event) (delivered bool, err error) {
	q := url.Values{}
	q.Set("filters", `{"type":["container"]}`)
	q.Set("since", fmt.Sprintf("%d.%09d", since.Unix(), since.Nanosecond()))
	res, err := c.do(ctx, http.MethodGet, "/events?"+q.Encode())
	if err != nil {
		return false, fmt.Errorf("open event stream: %w", err)
	}
	defer res.Body.Close()
	resumed := *since
	lines := bufio.NewScanner(res.Body)
	lines.Buffer(make([]byte, 4096), maxEventBytes)
	for lines.Scan() {
		var m struct {
			Action string
			Actor  struct {
				ID         string
				Attributes map[string]string
			}
			TimeNano int64 `json:"timeNano"`
		}
		if err := json.Unmarshal(lines.Bytes(), &m); err != nil {
			return delivered, fmt.Errorf("decode event: %w", err)
		}
		at := time.Unix(0, m.TimeNano)
		if at.Equal(resumed) {
			continue // "since" is inclusive; this one was already delivered
		}
		action, detail, _ := strings.Cut(m.Action, ": ")
		if len(detail) > maxDetailBytes {
			detail = strings.ToValidUTF8(detail[:maxDetailBytes], "")
		}
		ev := Event{Action: action, Detail: detail, ID: m.Actor.ID, Attributes: m.Actor.Attributes, At: at}
		select {
		case out <- ev:
		case <-ctx.Done():
			return delivered, ctx.Err()
		}
		delivered = true
		if at.After(*since) {
			*since = at
		}
	}
	if err := lines.Err(); err != nil {
		return delivered, fmt.Errorf("read event stream: %w", err)
	}
	return delivered, fmt.Errorf("event stream closed")
}
