package alert

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"warden/internal/hub/adapter/probe"
)

const sendTimeout = 15 * time.Second

// SendError says why a delivery failed, without addresses or secrets.
type SendError struct {
	Channel   string
	Reason    string
	Permanent bool // retrying the same request cannot help
}

func (e *SendError) Error() string { return e.Channel + ": " + e.Reason }

// HTTPOptions configures the channels that deliver over HTTPS.
type HTTPOptions struct {
	// Client replaces the guarded client; it must not follow redirects.
	Client *http.Client
	Guard  probe.Guard
}

func (o HTTPOptions) client() *http.Client {
	if o.Client != nil {
		c := *o.Client
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return &c
	}
	return o.Guard.HTTPClient(sendTimeout, nil)
}

// endpoint checks an address a person entered. The result is never put into an
// error because it may itself be the secret.
func endpoint(raw string, allowHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && !(allowHTTP && u.Scheme == "http")) {
		return errors.New("address must be an https URL without credentials")
	}
	return nil
}

func post(ctx context.Context, client *http.Client, channel, target string, body []byte, header http.Header) error {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return &SendError{Channel: channel, Reason: "invalid address", Permanent: true}
	}
	for k, v := range header {
		req.Header[k] = v
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		// err is a *url.Error whose text holds the whole URL, token included,
		// so none of it is passed on.
		reason := "connection failed"
		switch {
		case errors.Is(err, probe.ErrBlockedAddress):
			return &SendError{Channel: channel, Reason: probe.ErrBlockedAddress.Error(), Permanent: true}
		case errors.Is(err, context.DeadlineExceeded):
			reason = "timed out"
		}
		return &SendError{Channel: channel, Reason: reason}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode/100 == 2 {
		return nil
	}
	code := resp.StatusCode
	return &SendError{Channel: channel, Reason: "status " + strconv.Itoa(code),
		Permanent: code < 500 && code != http.StatusTooManyRequests && code != http.StatusRequestTimeout}
}

func heading(m Message) string {
	h := "[" + strings.ToUpper(m.Severity.String()) + "] Warden"
	if m.Repeats > 0 {
		h += fmt.Sprintf(" (+%d similar)", m.Repeats)
	}
	return h
}

// TelegramConfig configures a Telegram bot.
type TelegramConfig struct {
	Token  string
	ChatID string
	HTTP   HTTPOptions
}

// String hides the token.
func (TelegramConfig) String() string { return "TelegramConfig{redacted}" }

// Telegram sends through the Bot API.
type Telegram struct {
	url    func() string // a function so that printing the value shows nothing
	chat   string
	client *http.Client
}

var telegramToken = regexp.MustCompile(`^[0-9]{3,20}:[A-Za-z0-9_-]{10,100}$`)

// NewTelegram checks the configuration.
func NewTelegram(c TelegramConfig) (*Telegram, error) {
	if !telegramToken.MatchString(c.Token) {
		return nil, errors.New("telegram: token has the wrong form")
	}
	if c.ChatID == "" || len(c.ChatID) > 64 {
		return nil, errors.New("telegram: chat ID is required")
	}
	target := "https://api.telegram.org/bot" + c.Token + "/sendMessage"
	return &Telegram{url: func() string { return target }, chat: c.ChatID, client: c.HTTP.client()}, nil
}

// Name implements Channel.
func (*Telegram) Name() string { return "telegram" }

// String returns the name only.
func (t *Telegram) String() string { return t.Name() }

// Send implements Channel. Telegram makes no links inside a pre block.
func (t *Telegram) Send(ctx context.Context, m Message) error {
	text := "<b>" + html.EscapeString(heading(m)) + "</b>\n<pre>" + html.EscapeString(m.text()) + "</pre>"
	if m.Link != "" {
		text += "\n<a href=\"" + html.EscapeString(m.Link) + "\">Open in Warden</a>"
	}
	body, err := json.Marshal(map[string]any{
		"chat_id": t.chat, "text": text, "parse_mode": "HTML",
		"link_preview_options": map[string]any{"is_disabled": true},
	})
	if err != nil {
		return &SendError{Channel: t.Name(), Reason: "encoding", Permanent: true}
	}
	return post(ctx, t.client, t.Name(), t.url(), body, nil)
}

// SlackConfig configures a Slack incoming webhook.
type SlackConfig struct {
	WebhookURL string // a secret
	HTTP       HTTPOptions
	AllowHTTP  bool // for tests and local relays
}

// String hides the address.
func (SlackConfig) String() string { return "SlackConfig{redacted}" }

// Slack sends to an incoming webhook.
type Slack struct {
	url    func() string
	client *http.Client
}

// NewSlack checks the configuration.
func NewSlack(c SlackConfig) (*Slack, error) {
	if err := endpoint(c.WebhookURL, c.AllowHTTP); err != nil {
		return nil, fmt.Errorf("slack: %w", err)
	}
	return &Slack{url: func() string { return c.WebhookURL }, client: c.HTTP.client()}, nil
}

// Name implements Channel.
func (*Slack) Name() string { return "slack" }

// String returns the name only.
func (s *Slack) String() string { return s.Name() }

var slackEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "`", "'")

// Send implements Channel. Untrusted text goes in a code block, which Slack
// neither formats nor links; without backticks it cannot leave the block.
func (s *Slack) Send(ctx context.Context, m Message) error {
	text := "*" + heading(m) + "*\n```\n" + slackEscape.Replace(m.text()) + "\n```"
	if m.Link != "" {
		text += "\n<" + slackEscape.Replace(m.Link) + "|Open in Warden>"
	}
	body, err := json.Marshal(map[string]any{"text": text, "unfurl_links": false, "unfurl_media": false})
	if err != nil {
		return &SendError{Channel: s.Name(), Reason: "encoding", Permanent: true}
	}
	return post(ctx, s.client, s.Name(), s.url(), body, nil)
}

// Headers of a webhook request.
const (
	HeaderTimestamp = "X-Warden-Timestamp"
	HeaderSignature = "X-Warden-Signature"
)

// Sign returns the value of the signature header: HMAC-SHA256 over the
// timestamp, a dot and the body.
func Sign(secret []byte, timestamp string, body []byte) string {
	h := hmac.New(sha256.New, secret)
	h.Write([]byte(timestamp + "."))
	h.Write(body)
	return "sha256=" + hex.EncodeToString(h.Sum(nil))
}

// WebhookConfig configures a generic signed webhook.
type WebhookConfig struct {
	URL       string
	Secret    []byte // at least 16 bytes
	HTTP      HTTPOptions
	AllowHTTP bool
	Now       func() time.Time
}

// String hides the address and the key.
func (WebhookConfig) String() string { return "WebhookConfig{redacted}" }

// Webhook posts JSON signed with a shared key.
type Webhook struct {
	url    func() string
	key    func() []byte
	client *http.Client
	now    func() time.Time
}

// NewWebhook checks the configuration.
func NewWebhook(c WebhookConfig) (*Webhook, error) {
	if err := endpoint(c.URL, c.AllowHTTP); err != nil {
		return nil, fmt.Errorf("webhook: %w", err)
	}
	if len(c.Secret) < 16 {
		return nil, errors.New("webhook: secret must be at least 16 bytes")
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	key := bytes.Clone(c.Secret)
	return &Webhook{url: func() string { return c.URL }, key: func() []byte { return key }, client: c.HTTP.client(), now: c.Now}, nil
}

// Name implements Channel.
func (*Webhook) Name() string { return "webhook" }

// String returns the name only.
func (w *Webhook) String() string { return w.Name() }

type webhookBody struct {
	ID        string     `json:"id"`
	Severity  string     `json:"severity"`
	At        time.Time  `json:"at"`
	Repeats   int        `json:"repeats,omitempty"`
	Link      string     `json:"link,omitempty"`
	Untrusted webhookRaw `json:"untrusted"`
}

type webhookRaw struct {
	Title  string            `json:"title"`
	Body   string            `json:"body,omitempty"`
	Fields map[string]string `json:"fields,omitempty"`
}

// Send implements Channel.
func (w *Webhook) Send(ctx context.Context, m Message) error {
	b := webhookBody{ID: m.ID, Severity: m.Severity.String(), At: m.At.UTC(), Repeats: m.Repeats, Link: m.Link,
		Untrusted: webhookRaw{Title: m.Title, Body: m.Body}}
	if len(m.Fields) > 0 {
		b.Untrusted.Fields = map[string]string{}
		for _, f := range m.Fields {
			b.Untrusted.Fields[f.Name] = f.Value
		}
	}
	body, err := json.Marshal(b)
	if err != nil {
		return &SendError{Channel: w.Name(), Reason: "encoding", Permanent: true}
	}
	ts := strconv.FormatInt(w.now().Unix(), 10)
	h := http.Header{}
	h.Set(HeaderTimestamp, ts)
	h.Set(HeaderSignature, Sign(w.key(), ts, body))
	return post(ctx, w.client, w.Name(), w.url(), body, h)
}
