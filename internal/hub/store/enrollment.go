package store

import (
	"context"
	"fmt"
	"time"
)

// EnrollmentTTL is how long an enrollment token can be used.
const EnrollmentTTL = 15 * time.Minute

// Certificate is a client certificate issued to an agent.
type Certificate struct {
	Serial      string
	ServerID    string
	Fingerprint string
	NotBefore   time.Time
	NotAfter    time.Time
	RevokedAt   time.Time // zero while valid
}

// CreateEnrollmentToken stores the hash of a random token the caller
// generated. It replaces any unused token of the same server.
func (s *Store) CreateEnrollmentToken(ctx context.Context, serverID, token string) (time.Time, error) {
	if len(token) < 20 {
		return time.Time{}, fmt.Errorf("create enrollment token: too short: %w", ErrInvalid)
	}
	now := s.now()
	expires := now.Add(EnrollmentTTL)
	if _, err := s.core.w.ExecContext(ctx, `DELETE FROM enrollment_tokens WHERE server_id = ? AND used_at = 0`, serverID); err != nil {
		return time.Time{}, wrap("create enrollment token", err)
	}
	_, err := s.core.w.ExecContext(ctx, `INSERT INTO enrollment_tokens (hash, server_id, created_at, expires_at) VALUES (?, ?, ?, ?)`,
		hashSecret(token), serverID, ms(now), ms(expires))
	return fromMS(ms(expires)), wrap("create enrollment token", err)
}

// ConsumeEnrollmentToken spends a token and returns its server. Of any number
// of concurrent calls exactly one succeeds; an unknown, used or expired token
// is ErrNotFound.
func (s *Store) ConsumeEnrollmentToken(ctx context.Context, token string) (serverID string, err error) {
	now := ms(s.now())
	err = s.core.w.QueryRowContext(ctx, `UPDATE enrollment_tokens SET used_at = ?
		WHERE hash = ? AND used_at = 0 AND expires_at > ? RETURNING server_id`, now, hashSecret(token), now).Scan(&serverID)
	return serverID, wrap("consume enrollment token", err)
}

// AddCertificate records an issued agent certificate.
func (s *Store) AddCertificate(ctx context.Context, c Certificate) error {
	_, err := s.core.w.ExecContext(ctx, `INSERT INTO agent_certificates
		(serial, server_id, fingerprint, not_before, not_after, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		c.Serial, c.ServerID, c.Fingerprint, ms(c.NotBefore), ms(c.NotAfter), ms(s.now()))
	return wrap("add certificate", err)
}

const certificateColumns = `SELECT serial, server_id, fingerprint, not_before, not_after, revoked_at FROM agent_certificates`

func scanCertificate(r scanner) (Certificate, error) {
	var c Certificate
	var nb, na, rev int64
	err := r.Scan(&c.Serial, &c.ServerID, &c.Fingerprint, &nb, &na, &rev)
	c.NotBefore, c.NotAfter, c.RevokedAt = fromMS(nb), fromMS(na), fromMS(rev)
	return c, err
}

// Certificate looks a certificate up by serial number. The caller checks
// RevokedAt and the validity period.
func (s *Store) Certificate(ctx context.Context, serial string) (Certificate, error) {
	c, err := scanCertificate(s.core.r.QueryRowContext(ctx, certificateColumns+` WHERE serial = ?`, serial))
	return c, wrap("get certificate", err)
}

// Certificates returns a server's certificates, newest first.
func (s *Store) Certificates(ctx context.Context, serverID string) ([]Certificate, error) {
	out, err := collect(ctx, s.core.r, scanCertificate,
		certificateColumns+` WHERE server_id = ? ORDER BY created_at DESC LIMIT 100`, serverID)
	return out, wrap("list certificates", err)
}

// RevokeCertificates revokes every certificate of a server.
func (s *Store) RevokeCertificates(ctx context.Context, serverID string) error {
	_, err := s.core.w.ExecContext(ctx, `UPDATE agent_certificates SET revoked_at = ? WHERE server_id = ? AND revoked_at = 0`,
		ms(s.now()), serverID)
	return wrap("revoke certificates", err)
}
