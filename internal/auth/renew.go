// internal/auth/renew.go
package auth

import (
	"context"
	"crypto/x509"
	"errors"
	"log"
	"time"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"github.com/zufardhiyaulhaq/ochyros/internal/backend"
	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/gen"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// CallerGeneration extracts the verified peer leaf cert's generation.
func CallerGeneration(ctx context.Context) (int64, bool) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return 0, false
	}
	ti, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(ti.State.VerifiedChains) == 0 || len(ti.State.VerifiedChains[0]) == 0 {
		return 0, false
	}
	return ca.GenerationFromCert(ti.State.VerifiedChains[0][0])
}

type renewSvc struct {
	apiv1.UnimplementedRenewServiceServer
	b  backend.Backend
	ca *ca.CA
}

func (s *renewSvc) Renew(ctx context.Context, req *apiv1.RenewRequest) (*apiv1.RenewResponse, error) {
	sid, ok := CallerSpiffeID(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "no verified client identity")
	}
	if sid.Kind == "user" { // D-07: humans re-authenticate, not renew
		return nil, status.Error(codes.PermissionDenied, "humans re-authenticate; use och login")
	}
	presented, ok := CallerGeneration(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "certificate carries no generation")
	}
	// Verify the CSR BEFORE bumping so a malformed CSR cannot advance the counter.
	csr, err := x509.ParseCertificateRequest(req.Csr)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid CSR")
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid CSR signature")
	}
	next, err := gen.Bump(ctx, s.b, sid.String(), presented)
	if err != nil {
		switch {
		case errors.Is(err, gen.ErrReplay):
			// Server-side operator alarm only — "replay"/snapshot-restore never
			// reaches the client. The client-facing message below is byte-identical
			// to the ErrAnomaly/ErrNoIdentity branch so a stale-cert caller cannot
			// read the trailer to learn which check tripped (no oracle invariant).
			log.Printf("renew result=replay sid=%q presented=%d — likely snapshot restore; re-join to recover", sid.String(), presented)
			return nil, status.Error(codes.PermissionDenied, "generation not accepted; re-join to recover")
		case errors.Is(err, gen.ErrAnomaly):
			log.Printf("renew result=anomaly sid=%q presented=%d — cert generation ahead of record; likely a stale clone after a re-join; re-join to recover", sid.String(), presented)
			return nil, status.Error(codes.PermissionDenied, "generation not accepted; re-join to recover")
		case errors.Is(err, gen.ErrNoIdentity):
			log.Printf("renew result=no_record sid=%q — no generation record for identity; re-join to recover", sid.String())
			return nil, status.Error(codes.PermissionDenied, "generation not accepted; re-join to recover")
		case errors.Is(err, gen.ErrConcurrent):
			return nil, status.Error(codes.Aborted, "concurrent renewal; retry")
		default:
			return nil, status.Error(codes.Internal, "renew failed")
		}
	}
	bundle, err := s.ca.SignHost(ca.HostCertRequest{PublicKey: csr.PublicKey, ID: sid, Generation: next})
	if err != nil {
		return nil, status.Error(codes.Internal, "issuance failed")
	}
	// Re-issue the SSH host cert over the same key (host id = the caller's SPIFFE id),
	// plus the SSH User CA public key, so the node's SSH material renews with its X.509 cert.
	sshHostPub, err := ssh.NewPublicKey(csr.PublicKey)
	if err != nil {
		return nil, status.Error(codes.Internal, "renew failed")
	}
	sshCert, err := s.ca.SignSSHHost(sshHostPub, sid.ID, 24*time.Hour)
	if err != nil {
		return nil, status.Error(codes.Internal, "renew failed")
	}
	sshUserCA, err := s.ca.SSHUserCAAuthorizedKey()
	if err != nil {
		return nil, status.Error(codes.Internal, "renew failed")
	}
	log.Printf("renew result=ok sid=%q gen=%d", sid.String(), next)
	return &apiv1.RenewResponse{
		CertPem: bundle.CertPEM, ChainPem: bundle.ChainPEM, CaBundlePem: s.ca.TrustBundlePEM(),
		SshHostCert: ssh.MarshalAuthorizedKey(sshCert), SshUserCa: sshUserCA,
	}, nil
}
