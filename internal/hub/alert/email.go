package alert

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"warden/internal/hub/adapter/probe"
)

// SMTPConfig configures email. TLS is always used: from the first byte on
// port 465 or when ImplicitTLS is set, otherwise STARTTLS, and a server that
// does not offer it gets nothing.
type SMTPConfig struct {
	Host        string
	Port        int // 587 by default
	ImplicitTLS bool
	Username    string // empty sends without authentication
	Password    string
	From        string
	To          []string
	TLS         *tls.Config // optional; ServerName defaults to Host
	Guard       probe.Guard
}

// String hides the credentials.
func (SMTPConfig) String() string { return "SMTPConfig{redacted}" }

// Email sends through an SMTP server.
type Email struct {
	host, addr, from string
	to               []string
	implicit         bool
	auth             smtp.Auth
	tls              *tls.Config
	guard            probe.Guard
}

// NewEmail checks the configuration.
func NewEmail(c SMTPConfig) (*Email, error) {
	if c.Port == 0 {
		c.Port = 587
	}
	if c.Host == "" || c.Port < 1 || c.Port > 65535 {
		return nil, errors.New("email: host and port are required")
	}
	from, err := mail.ParseAddress(c.From)
	if err != nil {
		return nil, errors.New("email: invalid sender address")
	}
	if len(c.To) == 0 || len(c.To) > 20 {
		return nil, errors.New("email: between 1 and 20 recipients are required")
	}
	e := &Email{host: c.Host, addr: net.JoinHostPort(c.Host, strconv.Itoa(c.Port)), from: from.Address,
		implicit: c.ImplicitTLS || c.Port == 465, guard: c.Guard}
	for _, t := range c.To {
		a, err := mail.ParseAddress(t)
		if err != nil {
			return nil, errors.New("email: invalid recipient address")
		}
		e.to = append(e.to, a.Address)
	}
	if c.TLS != nil {
		e.tls = c.TLS.Clone()
	} else {
		e.tls = &tls.Config{}
	}
	if e.tls.ServerName == "" {
		e.tls.ServerName = c.Host
	}
	if e.tls.MinVersion == 0 {
		e.tls.MinVersion = tls.VersionTLS12
	}
	if c.Username != "" {
		e.auth = smtp.PlainAuth("", c.Username, c.Password, c.Host)
	}
	return e, nil
}

// Name implements Channel.
func (*Email) Name() string { return "email" }

// String returns the name only.
func (e *Email) String() string { return e.Name() }

// Send implements Channel.
func (e *Email) Send(ctx context.Context, m Message) error {
	stage, err := e.send(ctx, m)
	if err == nil {
		return nil
	}
	// Server replies can echo what was sent, so only the step and the reply
	// code are reported.
	out := &SendError{Channel: e.Name(), Reason: stage + " failed"}
	var reply *textproto.Error
	if errors.As(err, &reply) {
		out.Reason += fmt.Sprintf(" with status %d", reply.Code)
		out.Permanent = reply.Code >= 500
	}
	if errors.Is(err, probe.ErrBlockedAddress) {
		out.Reason, out.Permanent = probe.ErrBlockedAddress.Error(), true
	}
	return out
}

func (e *Email) send(ctx context.Context, m Message) (stage string, err error) {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	conn, err := e.guard.Dialer(sendTimeout).DialContext(ctx, "tcp", e.addr)
	if err != nil {
		return "connect", err
	}
	defer conn.Close()
	if d, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(d); err != nil {
			return "connect", err
		}
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if e.implicit {
		conn = tls.Client(conn, e.tls)
	}
	c, err := smtp.NewClient(conn, e.host)
	if err != nil {
		return "greeting", err
	}
	defer c.Close()
	if !e.implicit {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return "starttls", errors.New("not offered")
		}
		if err := c.StartTLS(e.tls); err != nil {
			return "starttls", err
		}
	}
	if e.auth != nil {
		if err := c.Auth(e.auth); err != nil {
			return "authentication", err
		}
	}
	if err := c.Mail(e.from); err != nil {
		return "sender", err
	}
	for _, to := range e.to {
		if err := c.Rcpt(to); err != nil {
			return "recipient", err
		}
	}
	w, err := c.Data()
	if err != nil {
		return "data", err
	}
	if err := e.write(w, m); err != nil {
		return "data", err
	}
	if err := w.Close(); err != nil {
		return "data", err
	}
	// The message is accepted; a failing goodbye must not send it twice.
	_ = c.Quit()
	return "", nil
}

func (e *Email) write(w io.Writer, m Message) error {
	subject := clean(heading(m)+": "+defang(m.Title), maxTitle, false)
	head := "From: " + e.from + "\r\n" +
		"To: " + strings.Join(e.to, ", ") + "\r\n" +
		"Subject: " + mime.QEncoding.Encode("utf-8", subject) + "\r\n" +
		"Date: " + m.At.Format(time.RFC1123Z) + "\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"Content-Transfer-Encoding: quoted-printable\r\n" +
		"Auto-Submitted: auto-generated\r\n\r\n"
	if _, err := io.WriteString(w, head); err != nil {
		return err
	}
	body := defang(m.text())
	if m.Link != "" {
		body += "\n\nOpen in Warden: " + m.Link
	}
	q := quotedprintable.NewWriter(w)
	if _, err := io.WriteString(q, body+"\n"); err != nil {
		return err
	}
	return q.Close()
}
