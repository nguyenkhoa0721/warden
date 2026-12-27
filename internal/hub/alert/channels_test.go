package alert_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"warden/internal/hub/adapter/probe"
	"warden/internal/hub/alert"
)

var hostile = alert.Message{ID: "1", Severity: alert.Critical, At: time.Unix(1_700_000_000, 0),
	Title: "</pre><a href=x>", Body: "```\n<!channel> see http://evil.example.com or evil.example.com @bob",
	Link: "https://a.warden.example.com/incidents/1"}

type rt func(*http.Request) (*http.Response, error)

func (f rt) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTelegram(t *testing.T) {
	const token = "123456:SECRET_token_value"
	var sent map[string]any
	status := 200
	var fail error
	client := &http.Client{Transport: rt(func(r *http.Request) (*http.Response, error) {
		if fail != nil {
			return nil, fail
		}
		sent = nil
		_ = json.NewDecoder(r.Body).Decode(&sent)
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(token))}, nil
	})}
	cfg := alert.TelegramConfig{Token: token, ChatID: "1", HTTP: alert.HTTPOptions{Client: client}}
	ch, err := alert.NewTelegram(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.Send(context.Background(), hostile); err != nil {
		t.Fatal(err)
	}
	text := sent["text"].(string)
	if strings.Count(text, "</pre>") != 1 || strings.Count(text, "<a ") != 1 || !strings.Contains(text, "&lt;/pre&gt;") {
		t.Errorf("markup escaped wrongly: %s", text)
	}
	for _, bad := range []func(){
		func() { fail = errors.New("boom " + token) },
		func() { fail, status = nil, 401 },
	} {
		bad()
		err := ch.Send(context.Background(), hostile)
		if err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("err = %v", err)
		}
	}
	for _, v := range []string{fmt.Sprintf("%v %+v", ch, ch), fmt.Sprintf("%v %+v", cfg, cfg)} {
		if strings.Contains(v, "SECRET") {
			t.Errorf("printed secret: %s", v)
		}
	}
	_, err = alert.NewTelegram(alert.TelegramConfig{Token: "1:SECRET/../x", ChatID: "1"})
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("bad token: %v", err)
	}
}

func TestSlackAndWebhook(t *testing.T) {
	var body []byte
	var header http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/ok", http.StatusTemporaryRedirect)
			return
		}
		body, _ = io.ReadAll(r.Body)
		header = r.Header
	}))
	defer srv.Close()
	open := alert.HTTPOptions{Guard: probe.Guard{AllowLoopback: true}}

	slack, err := alert.NewSlack(alert.SlackConfig{WebhookURL: srv.URL + "/ok", AllowHTTP: true, HTTP: open})
	if err != nil {
		t.Fatal(err)
	}
	if err := slack.Send(context.Background(), hostile); err != nil {
		t.Fatal(err)
	}
	var s struct{ Text string }
	_ = json.Unmarshal(body, &s)
	if strings.Count(s.Text, "```") != 2 || strings.Contains(s.Text, "<!channel>") {
		t.Errorf("slack text: %s", s.Text)
	}

	secret := []byte("0123456789abcdef")
	hook, err := alert.NewWebhook(alert.WebhookConfig{URL: srv.URL + "/ok", Secret: secret, AllowHTTP: true, HTTP: open})
	if err != nil {
		t.Fatal(err)
	}
	if err := hook.Send(context.Background(), hostile); err != nil {
		t.Fatal(err)
	}
	if header.Get(alert.HeaderSignature) != alert.Sign(secret, header.Get(alert.HeaderTimestamp), body) {
		t.Error("bad signature")
	}

	for name, c := range map[string]alert.SlackConfig{
		"redirect": {WebhookURL: srv.URL + "/redirect?SECRET", AllowHTTP: true, HTTP: open},
		"loopback": {WebhookURL: srv.URL + "/SECRET", AllowHTTP: true},
		"metadata": {WebhookURL: "http://169.254.169.254/SECRET", AllowHTTP: true},
	} {
		ch, err := alert.NewSlack(c)
		if err != nil {
			t.Fatal(err)
		}
		err = ch.Send(context.Background(), hostile)
		var se *alert.SendError
		if !errors.As(err, &se) || !se.Permanent || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, u := range []string{"http://example.com/SECRET", "https://u:SECRET@example.com", "://SECRET"} {
		if _, err := alert.NewSlack(alert.SlackConfig{WebhookURL: u}); err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%s: %v", u, err)
		}
	}
}

// smtpServer is just enough of RFC 5321 with STARTTLS.
func smtpServer(t *testing.T, cert tls.Certificate, starttls bool, data chan<- string) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		say := func(s string) { fmt.Fprint(conn, s+"\r\n") }
		say("220 hi")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch cmd := strings.ToUpper(strings.Fields(line + " x")[0]); cmd {
			case "EHLO":
				if starttls {
					say("250-hi\r\n250 STARTTLS")
				} else {
					say("250 hi")
				}
			case "STARTTLS":
				say("220 go")
				conn = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
				r = bufio.NewReader(conn)
				starttls = false
			case "DATA":
				say("354 go")
				var b strings.Builder
				for {
					l, err := r.ReadString('\n')
					if err != nil || l == ".\r\n" {
						break
					}
					b.WriteString(l)
				}
				data <- b.String()
				say("250 ok")
			case "QUIT":
				say("221 bye")
				return
			default:
				say("250 ok")
			}
		}
	}()
	return l.Addr().String()
}

func TestEmail(t *testing.T) {
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	defer ts.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	send := func(starttls bool) (string, error) {
		data := make(chan string, 1)
		host, port, _ := net.SplitHostPort(smtpServer(t, ts.TLS.Certificates[0], starttls, data))
		p, _ := strconv.Atoi(port)
		e, err := alert.NewEmail(alert.SMTPConfig{Host: host, Port: p, From: "warden@example.com",
			To: []string{"ops@example.com"}, TLS: &tls.Config{RootCAs: roots}, Guard: probe.Guard{AllowLoopback: true}})
		if err != nil {
			t.Fatal(err)
		}
		if err := e.Send(context.Background(), hostile); err != nil {
			return "", err
		}
		return <-data, nil
	}
	got, err := send(true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "http://evil") || strings.Contains(got, "evil.example") || strings.Contains(got, "@bob") {
		t.Errorf("address left linkable:\n%s", got)
	}
	if _, err := send(false); err == nil {
		t.Error("sent without TLS")
	}
	for _, bad := range []alert.SMTPConfig{
		{Host: "h", From: "a@b.c\r\nBcc: x@y.z", To: []string{"a@b.c"}},
		{Host: "h", From: "a@b.c", To: []string{"a@b.c\r\nDATA"}},
		{Host: "h", From: "a@b.c"},
	} {
		if _, err := alert.NewEmail(bad); err == nil {
			t.Errorf("accepted %+v", bad.To)
		}
	}
}
