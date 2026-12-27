package coolify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"warden/internal/hub/adapter/probe"
)

// Server is a machine Coolify manages.
type Server struct {
	UUID string `json:"uuid"`
	Name string `json:"name"`
	IP   string `json:"ip"`
	Port int    `json:"port"`
	User string `json:"user"`
}

// Deployment is one deployment. The API names no author.
type Deployment struct {
	UUID            string `json:"deployment_uuid"`
	ApplicationName string `json:"application_name"`
	ServerName      string `json:"server_name"`
	Status          string `json:"status"`
	Commit          string `json:"commit"`
	CommitMessage   string `json:"commit_message"`
	PullRequestID   int    `json:"pull_request_id"`
	CreatedAt       string `json:"created_at"`
	UpdatedAt       string `json:"updated_at"`
}

// ClientConfig configures the API client.
type ClientConfig struct {
	BaseURL   string // the Coolify instance, for example "https://coolify.example.com"
	Token     string // a token with the read ability only
	AllowHTTP bool   // the token then travels unencrypted
	HTTP      *http.Client
}

// String hides the token.
func (ClientConfig) String() string { return "ClientConfig{redacted}" }

// Client reads the Coolify API. It has no call that changes anything.
type Client struct {
	base  string
	token func() string
	http  *http.Client
}

const maxResponse = 16 << 20 // deployment lists include build logs

// NewClient checks the configuration.
func NewClient(c ClientConfig) (*Client, error) {
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || (u.Scheme != "https" && !(c.AllowHTTP && u.Scheme == "http")) {
		return nil, errors.New("coolify: base URL must be an https address")
	}
	if c.Token == "" || strings.ContainsAny(c.Token, "\r\n") {
		return nil, errors.New("coolify: token is required")
	}
	client := probe.Guard{}.HTTPClient(20*time.Second, nil)
	if c.HTTP != nil {
		cp := *c.HTTP
		cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client = &cp
	}
	token := c.Token
	return &Client{base: strings.TrimRight(u.String(), "/") + "/api/v1", token: func() string { return token }, http: client}, nil
}

func (c *Client) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return errors.New("coolify: invalid request")
	}
	req.Header.Set("Authorization", "Bearer "+c.token())
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("coolify: request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("coolify: status %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponse)).Decode(out); err != nil {
		return errors.New("coolify: response is not the expected JSON")
	}
	return nil
}

var uuidPattern = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// Servers lists Coolify's servers.
func (c *Client) Servers(ctx context.Context) ([]Server, error) {
	var out []Server
	if err := c.get(ctx, "/servers", &out); err != nil {
		return nil, err
	}
	out = out[:min(len(out), 500)]
	for i := range out {
		s := &out[i]
		s.UUID, s.Name, s.IP, s.User = bound(s.UUID), bound(s.Name), bound(s.IP), bound(s.User)
	}
	return out, nil
}

// Deployments lists the deployments running now.
func (c *Client) Deployments(ctx context.Context) ([]Deployment, error) {
	var out []Deployment
	if err := c.get(ctx, "/deployments", &out); err != nil {
		return nil, err
	}
	return boundAll(out), nil
}

// Deployment returns one deployment, which is where a webhook's commit is found.
func (c *Client) Deployment(ctx context.Context, uuid string) (Deployment, error) {
	if !uuidPattern.MatchString(uuid) {
		return Deployment{}, errors.New("coolify: invalid deployment ID")
	}
	var out Deployment
	if err := c.get(ctx, "/deployments/"+uuid, &out); err != nil {
		return Deployment{}, err
	}
	return boundAll([]Deployment{out})[0], nil
}

// ApplicationDeployments lists an application's newest deployments, at most 100.
func (c *Client) ApplicationDeployments(ctx context.Context, applicationUUID string, take int) ([]Deployment, error) {
	if !uuidPattern.MatchString(applicationUUID) {
		return nil, errors.New("coolify: invalid application ID")
	}
	take = max(1, min(take, 100))
	var out struct {
		Deployments []Deployment `json:"deployments"`
	}
	if err := c.get(ctx, "/deployments/applications/"+applicationUUID+"?take="+strconv.Itoa(take), &out); err != nil {
		return nil, err
	}
	return boundAll(out.Deployments), nil
}

func boundAll(d []Deployment) []Deployment {
	d = d[:min(len(d), 100)]
	for i := range d {
		v := &d[i]
		// Keep the words of separate lines apart before controls are dropped.
		v.CommitMessage = strings.Join(strings.Fields(v.CommitMessage), " ")
		for _, s := range []*string{&v.UUID, &v.ApplicationName, &v.ServerName, &v.Status, &v.Commit, &v.CommitMessage, &v.CreatedAt, &v.UpdatedAt} {
			*s = bound(*s)
		}
	}
	return d
}
