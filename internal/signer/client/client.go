// Package client is how the hub talks to warden-signer.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/signer"
)

const (
	timeout     = 20 * time.Second
	maxResponse = 8 << 20
)

// Client calls the signer over its Unix socket.
type Client struct{ http *http.Client }

// New returns a client for the socket at path.
func New(path string) *Client {
	return &Client{http: &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", path)
			},
			MaxConnsPerHost:     8,
			MaxIdleConnsPerHost: 2,
			IdleConnTimeout:     20 * time.Second,
		},
	}}
}

// call sends in, or GETs when in is nil, and decodes the answer into out.
// Refusals come back as the signer package's errors.
func (c *Client) call(ctx context.Context, path string, in, out any) error {
	method, body := http.MethodGet, io.Reader(nil)
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("signer client: encode: %w", err)
		}
		if len(b) > signer.MaxApproveBody {
			return fmt.Errorf("%w: request is too large", signer.ErrInvalid)
		}
		method, body = http.MethodPost, bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://signer"+path, body)
	if err != nil {
		return fmt.Errorf("signer client: %w", err)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("signer client: call signer: %w", err)
	}
	defer res.Body.Close()
	dec := json.NewDecoder(io.LimitReader(res.Body, maxResponse))
	if res.StatusCode != http.StatusOK {
		var e signer.ErrorResponse
		if err := dec.Decode(&e); err != nil {
			return fmt.Errorf("signer client: status %d", res.StatusCode)
		}
		if known, ok := signer.ErrorCodes()[e.Code]; ok {
			return fmt.Errorf("%w (%s)", known, e.Message)
		}
		return errors.New("signer client: " + e.Message)
	}
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("signer client: decode: %w", err)
	}
	return nil
}

// PublicKeys returns the signer's public keys.
func (c *Client) PublicKeys(ctx context.Context) (signer.PublicKeys, error) {
	var out signer.PublicKeys
	return out, c.call(ctx, signer.PathKeys, nil, &out)
}

// Passkeys returns the registry and whether setup is still needed.
func (c *Client) Passkeys(ctx context.Context) (signer.PasskeysResponse, error) {
	var out signer.PasskeysResponse
	return out, c.call(ctx, signer.PathPasskeys, nil, &out)
}

// Approve returns the payloads signed, see signer.Signer.Approve.
func (c *Client) Approve(ctx context.Context, payloads [][]byte, assertion []byte) ([]*wardenv1.SignedCommand, error) {
	var out signer.ApproveResponse
	if err := c.call(ctx, signer.PathApprove, signer.ApproveRequest{Payloads: payloads, Assertion: assertion}, &out); err != nil {
		return nil, err
	}
	if len(out.Signed) != len(payloads) {
		return nil, errors.New("signer client: wrong number of signatures")
	}
	signed := make([]*wardenv1.SignedCommand, len(out.Signed))
	for i, b := range out.Signed {
		signed[i] = new(wardenv1.SignedCommand)
		if err := proto.Unmarshal(b, signed[i]); err != nil {
			return nil, fmt.Errorf("signer client: decode signed command: %w", err)
		}
	}
	return signed, nil
}

// IssueSSHCertificate returns a terminal certificate.
func (c *Client) IssueSSHCertificate(ctx context.Context, req signer.SSHRequest) (*signer.SSHResult, error) {
	out := new(signer.SSHResult)
	if err := c.call(ctx, signer.PathSSH, req, out); err != nil {
		return nil, err
	}
	return out, nil
}

// ApplyChange changes the registry with an owner's assertion.
func (c *Client) ApplyChange(ctx context.Context, change signer.Change, assertion []byte) (*signer.ChangeResult, error) {
	out := new(signer.ChangeResult)
	if err := c.call(ctx, signer.PathChange, signer.ChangeRequest{Change: change, Assertion: assertion}, out); err != nil {
		return nil, err
	}
	return out, nil
}

// BeginRegistration starts adding a passkey to userID, or to a new user when
// it is empty.
func (c *Client) BeginRegistration(ctx context.Context, userID string) (signer.Ceremony, error) {
	var out signer.Ceremony
	return out, c.call(ctx, signer.PathRegistration, signer.RegistrationRequest{UserID: userID}, &out)
}

// BeginSetup starts registering the first owner.
func (c *Client) BeginSetup(ctx context.Context, code string) (signer.Ceremony, error) {
	var out signer.Ceremony
	return out, c.call(ctx, signer.PathSetupBegin, signer.CodeRequest{Code: code}, &out)
}

// FinishSetup registers the first owner.
func (c *Client) FinishSetup(ctx context.Context, token, name string, registration []byte) (*signer.ChangeResult, error) {
	out := new(signer.ChangeResult)
	in := signer.FinishRequest{Token: token, Name: name, Registration: registration}
	if err := c.call(ctx, signer.PathSetupFinish, in, out); err != nil {
		return nil, err
	}
	return out, nil
}

// BeginRecovery starts replacing a lost passkey.
func (c *Client) BeginRecovery(ctx context.Context, code string) (signer.Ceremony, error) {
	var out signer.Ceremony
	return out, c.call(ctx, signer.PathRecoveryBegin, signer.CodeRequest{Code: code}, &out)
}

// FinishRecovery registers the replacement passkey.
func (c *Client) FinishRecovery(ctx context.Context, token string, registration []byte) (*signer.Passkey, error) {
	out := new(signer.Passkey)
	in := signer.FinishRequest{Token: token, Registration: registration}
	if err := c.call(ctx, signer.PathRecoveryFinish, in, out); err != nil {
		return nil, err
	}
	return out, nil
}
