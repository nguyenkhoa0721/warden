package probe

import (
	"crypto/tls"
	"net/http"
	"time"
)

// HTTPClient returns a client that dials through the guard, follows no
// redirect and uses no environment proxy, so the guard sees the real
// destination. tlsConfig may be nil.
func (g Guard) HTTPClient(timeout time.Duration, tlsConfig *tls.Config) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:            g.Dialer(timeout).DialContext,
			TLSClientConfig:        tlsConfig,
			TLSHandshakeTimeout:    timeout,
			MaxResponseHeaderBytes: 64 << 10,
			ForceAttemptHTTP2:      true,
			MaxIdleConns:           16,
			IdleConnTimeout:        30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
