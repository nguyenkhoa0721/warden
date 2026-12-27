package pki

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"time"
)

const revocationTimeout = 5 * time.Second

// Revocations says whether an agent certificate has been withdrawn, for
// example because its server was deleted.
type Revocations interface {
	IsRevoked(ctx context.Context, serverID string, serial *big.Int) (bool, error)
}

// ErrRevoked means the certificate has been withdrawn.
var ErrRevoked = errors.New("certificate is revoked")

// PeerServerID identifies the agent on a verified connection and checks
// revocation again. Connections live for days, so a handler calls this per
// request and the gateway also drops streams when it revokes a server.
func PeerServerID(ctx context.Context, state *tls.ConnectionState, revocations Revocations) (string, error) {
	if state == nil || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return "", errors.New("no verified client certificate")
	}
	return checkCertificate(ctx, state.VerifiedChains[0][0], revocations)
}

func checkCertificate(ctx context.Context, cert *x509.Certificate, revocations Revocations) (string, error) {
	id, err := ServerID(cert)
	if err != nil {
		return "", err
	}
	if revocations == nil {
		return "", errors.New("no revocation list")
	}
	revoked, err := revocations.IsRevoked(ctx, id, cert.SerialNumber)
	if err != nil {
		return "", fmt.Errorf("check revocation: %w", err)
	}
	if revoked {
		return "", ErrRevoked
	}
	return id, nil
}

func pool(trust []*x509.Certificate) (*x509.CertPool, error) {
	if len(trust) == 0 {
		return nil, errors.New("no trusted CA")
	}
	p := x509.NewCertPool()
	for _, c := range trust {
		p.AddCert(c)
	}
	return p, nil
}

// AgentPortConfig is the hub's TLS configuration for enrolled agents. trust
// lists every CA whose agents are accepted, which includes the other hub's.
func AgentPortConfig(cert tls.Certificate, trust []*x509.Certificate, revocations Revocations, now func() time.Time) (*tls.Config, error) {
	roots, err := pool(trust)
	if err != nil {
		return nil, err
	}
	if revocations == nil {
		return nil, errors.New("no revocation list")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    roots,
		Time:         now,
		// Runs on resumed sessions too, unlike VerifyPeerCertificate.
		VerifyConnection: func(state tls.ConnectionState) error {
			ctx, cancel := context.WithTimeout(context.Background(), revocationTimeout)
			defer cancel()
			_, err := PeerServerID(ctx, &state, revocations)
			return err
		},
	}, nil
}

// EnrollmentPortConfig is the hub's TLS configuration for the listener that
// serves only EnrollmentService.
func EnrollmentPortConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
}

// AgentClientConfig is an enrolled agent's TLS configuration. Only the pinned
// CAs can vouch for the hub.
func AgentClientConfig(cert tls.Certificate, trust []*x509.Certificate, serverName string, now func() time.Time) (*tls.Config, error) {
	roots, err := pool(trust)
	if err != nil {
		return nil, err
	}
	if serverName == "" {
		return nil, errors.New("no hub name")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		RootCAs:      roots,
		ServerName:   serverName,
		Time:         now,
	}, nil
}

// EnrollmentClientConfig is used before the agent has any CA certificate: it
// accepts a hub whose chain leads to the CA with the given fingerprint.
func EnrollmentClientConfig(fingerprint [32]byte, serverName string, now func() time.Time) (*tls.Config, error) {
	if serverName == "" {
		return nil, errors.New("no hub name")
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: serverName,
		Time:       now,
		// The default verification needs the root in advance. It is replaced,
		// not removed: VerifyConnection below verifies chain and name.
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			certs := state.PeerCertificates
			for _, c := range certs {
				sum := sha256.Sum256(c.Raw)
				if subtle.ConstantTimeCompare(sum[:], fingerprint[:]) != 1 {
					continue
				}
				roots := x509.NewCertPool()
				roots.AddCert(c)
				_, err := certs[0].Verify(x509.VerifyOptions{
					Roots:       roots,
					DNSName:     serverName,
					CurrentTime: now(),
					KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				})
				return err
			}
			return errors.New("hub does not present the pinned CA")
		},
	}, nil
}
