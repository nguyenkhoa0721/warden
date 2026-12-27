package dockerapi

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// MaxBridges is the most bridge names BridgeNames returns.
const MaxBridges = 256

const bridgeNameOption = "com.docker.network.bridge.name"

// BridgeNames returns the names given to the bridges of networks that do not
// use Docker's own naming.
func (c *Client) BridgeNames(ctx context.Context) ([]string, error) {
	var list []struct {
		Options map[string]string
	}
	if err := c.get(ctx, "/networks", &list); err != nil {
		return nil, fmt.Errorf("list networks: %w", err)
	}
	var names []string
	for _, n := range list {
		if name := n.Options[bridgeNameOption]; name != "" && len(names) < MaxBridges {
			names = append(names, name)
		}
	}
	return names, nil
}

// NetworkChanges calls changed whenever the networks may have changed: each
// time the event stream opens and on every network event. It reconnects until
// ctx ends. changed must not block.
func (c *Client) NetworkChanges(ctx context.Context, changed func()) error {
	delay := minBackoff
	for {
		err := c.networkStream(ctx, changed)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil {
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

// networkStream returns nil when a stream that had opened ends.
func (c *Client) networkStream(ctx context.Context, changed func()) error {
	q := url.Values{"filters": {`{"type":["network"]}`}}
	res, err := c.do(ctx, http.MethodGet, "/events?"+q.Encode())
	if err != nil {
		return err
	}
	defer res.Body.Close()
	changed()
	lines := bufio.NewScanner(res.Body)
	lines.Buffer(make([]byte, 4096), maxEventBytes)
	for lines.Scan() {
		changed()
	}
	return nil
}
