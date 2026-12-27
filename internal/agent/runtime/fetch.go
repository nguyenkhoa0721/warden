package runtime

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"
)

// FetchRelease downloads from a hub and from nowhere else, following no
// redirect. The agent port is authenticated with the pinned CA; the hub's web
// port has a public certificate, and the release signature protects what
// comes from it either way.
func (a *Agent) FetchRelease(ctx context.Context, raw string) (io.ReadCloser, error) {
	hub, exact, err := a.hubOrigin(raw)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	var transport *http.Transport
	if exact {
		for _, l := range a.hubLinks() {
			if l.url == hub.GetUrl() {
				if transport, err = l.transport(); err != nil {
					return nil, err
				}
			}
		}
	}
	if transport == nil {
		web := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: u.Hostname()}
		transport = hubTransport(newHubDialer(web, hub, a.dialMemory(hub.GetUrl())))
	}
	client := &http.Client{Transport: transport, Timeout: 4 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		_ = res.Body.Close()
		return nil, errors.New("the hub answered " + res.Status)
	}
	return &closing{res.Body, transport}, nil
}

type closing struct {
	io.ReadCloser
	t *http.Transport
}

func (c *closing) Close() error {
	err := c.ReadCloser.Close()
	c.t.CloseIdleConnections()
	return err
}
