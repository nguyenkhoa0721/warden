// Package cloudflare fetches Cloudflare's published address ranges and turns
// "Under Attack" mode on for chosen zones for a limited time.
package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// DefaultBaseURL is Cloudflare's API.
const DefaultBaseURL = "https://api.cloudflare.com/client/v4"

// Config configures a Client.
type Config struct {
	Token   string // needs Zone Settings Write on the chosen zones only; not needed for ranges
	BaseURL string // DefaultBaseURL when empty
	HTTP    *http.Client
}

// String hides the token.
func (Config) String() string { return "Config{redacted}" }

// Client calls the Cloudflare API.
type Client struct {
	token func() string
	base  string
	http  *http.Client
}

// NewClient returns a client that follows no redirect.
func NewClient(c Config) *Client {
	if c.BaseURL == "" {
		c.BaseURL = DefaultBaseURL
	}
	client := http.Client{Timeout: 20 * time.Second}
	if c.HTTP != nil {
		client = *c.HTTP
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	token := c.Token
	return &Client{token: func() string { return token }, base: strings.TrimRight(c.BaseURL, "/"), http: &client}
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("cloudflare: encode: %w", err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return errors.New("cloudflare: invalid request")
	}
	if t := c.token(); t != "" {
		req.Header.Set("Authorization", "Bearer "+t)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("cloudflare: request: %w", err)
	}
	defer resp.Body.Close()
	var envelope struct {
		Success bool            `json:"success"`
		Result  json.RawMessage `json:"result"`
		Errors  []struct {
			Code int `json:"code"`
		} `json:"errors"`
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&envelope)
	if resp.StatusCode != http.StatusOK || err != nil || !envelope.Success {
		// Error messages are not passed on: only the numbers.
		code := 0
		if len(envelope.Errors) > 0 {
			code = envelope.Errors[0].Code
		}
		return fmt.Errorf("cloudflare: status %d, error code %d", resp.StatusCode, code)
	}
	if err := json.Unmarshal(envelope.Result, out); err != nil {
		return errors.New("cloudflare: unexpected result")
	}
	return nil
}

var (
	zonePattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
	levels      = map[string]bool{"off": true, "essentially_off": true, "low": true, "medium": true, "high": true, "under_attack": true}
)

type setting struct {
	Value string `json:"value"`
}

// SecurityLevel returns a zone's security level.
func (c *Client) SecurityLevel(ctx context.Context, zoneID string) (string, error) {
	if !zonePattern.MatchString(zoneID) {
		return "", errors.New("cloudflare: invalid zone ID")
	}
	var s setting
	if err := c.do(ctx, http.MethodGet, "/zones/"+zoneID+"/settings/security_level", nil, &s); err != nil {
		return "", err
	}
	if !levels[s.Value] {
		return "", errors.New("cloudflare: unknown security level")
	}
	return s.Value, nil
}

// SetSecurityLevel changes a zone's security level.
func (c *Client) SetSecurityLevel(ctx context.Context, zoneID, level string) error {
	if !zonePattern.MatchString(zoneID) || !levels[level] {
		return errors.New("cloudflare: invalid zone ID or level")
	}
	var s setting
	return c.do(ctx, http.MethodPatch, "/zones/"+zoneID+"/settings/security_level", setting{level}, &s)
}

// writeFile replaces path with v as JSON, mode 0600, surviving a crash.
func writeFile(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// readFile loads JSON written by writeFile; a missing file is not an error.
func readFile(path string, v any) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	return json.NewDecoder(io.LimitReader(f, 1<<20)).Decode(v)
}
