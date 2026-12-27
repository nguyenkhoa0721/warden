package ops

import (
	"context"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/signer"
)

// defaultSignerTimeout bounds one call to warden-signer, which answers from
// local disk.
const defaultSignerTimeout = 10 * time.Second

// boundedSigner gives every call a deadline. Approvals are completed one at a
// time, so a signer that hangs must not hold the next one for ever.
type boundedSigner struct {
	Signer
	timeout time.Duration
}

func (b boundedSigner) Approve(ctx context.Context, payloads [][]byte, assertion []byte) ([]*wardenv1.SignedCommand, error) {
	ctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	return b.Signer.Approve(ctx, payloads, assertion)
}

func (b boundedSigner) ApplyChange(ctx context.Context, change signer.Change, assertion []byte) (*signer.ChangeResult, error) {
	ctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	return b.Signer.ApplyChange(ctx, change, assertion)
}

func (b boundedSigner) IssueSSHCertificate(ctx context.Context, req signer.SSHRequest) (*signer.SSHResult, error) {
	ctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	return b.Signer.IssueSSHCertificate(ctx, req)
}

func (b boundedSigner) Passkeys(ctx context.Context) (signer.PasskeysResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	return b.Signer.Passkeys(ctx)
}

func (b boundedSigner) PublicKeys(ctx context.Context) (signer.PublicKeys, error) {
	ctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	return b.Signer.PublicKeys(ctx)
}
