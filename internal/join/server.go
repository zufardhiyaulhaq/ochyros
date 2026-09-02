// internal/join/server.go
package join

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"log"
	"regexp"
	"time"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"github.com/zufardhiyaulhaq/ochyros/internal/backend"
	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/gen"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"github.com/zufardhiyaulhaq/ochyros/internal/token"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

var hostIDRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?$`)

type server struct {
	apiv1.UnimplementedJoinServiceServer
	b  backend.Backend
	ca *ca.CA
}

// ServerTLS builds the join listener's server-side TLS config: it presents
// serverCertPEM/serverKeyPEM but does NOT require a client certificate — the
// caller is authenticated by the (single-use, consumed-on-validate) join
// token carried in the request, not by mTLS.
func ServerTLS(caObj *ca.CA, serverCertPEM, serverKeyPEM []byte) (*tls.Config, error) {
	cert, err := tls.X509KeyPair(serverCertPEM, serverKeyPEM)
	if err != nil {
		return nil, err
	}
	// Present the CA root too, so an agent that pins the root can anchor the chain
	// (pin verification needs the pinned cert to be IN the presented chain). RFC-allowed;
	// clients that already trust the root simply ignore the extra cert.
	for _, rc := range caObj.TrustBundle() {
		cert.Certificate = append(cert.Certificate, rc.Raw)
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert},
		ClientAuth:       tls.NoClientCert, // token-authenticated; no client cert
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}, nil
}

// New builds the gRPC join server: only JoinService is registered.
func New(b backend.Backend, caObj *ca.CA, serverTLS *tls.Config) *grpc.Server {
	s := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)))
	apiv1.RegisterJoinServiceServer(s, &server{b: b, ca: caObj})
	return s
}

func (s *server) Join(ctx context.Context, req *apiv1.JoinRequest) (*apiv1.JoinResponse, error) {
	// Best-effort id extraction for audit logging only (never the secret); a
	// malformed token yields tokID="", which is fine to log. This does not
	// affect auth/issuance — token.Validate below re-parses and does the real check.
	tokID, _, _ := token.Parse(req.Token)
	// 1. token: validate + atomically consume. Generic error, no oracle.
	if _, err := token.Validate(ctx, s.b, req.Token); err != nil {
		log.Printf("join method=token host_id=%q token_id=%q result=denied reason=token", req.HostId, tokID)
		return nil, status.Error(codes.PermissionDenied, "join denied")
	}
	// 2. CSR: parse + verify self-signature (proof of possession).
	csr, err := x509.ParseCertificateRequest(req.Csr)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid CSR")
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid CSR signature")
	}
	// 3. host_id shape.
	if !hostIDRe.MatchString(req.HostId) {
		return nil, status.Error(codes.InvalidArgument, "invalid host_id")
	}
	// 4. sign a host cert for spiffe://<td>/host/<host_id> — only the CSR's public key is used.
	id := identity.SpiffeID{TrustDomain: s.ca.TrustDomain(), Kind: "host", ID: req.HostId}
	bundle, err := s.ca.SignHost(ca.HostCertRequest{PublicKey: csr.PublicKey, ID: id})
	if err != nil {
		log.Printf("join method=token host_id=%q result=error reason=sign", req.HostId)
		return nil, status.Error(codes.Internal, "issuance failed")
	}
	// 5. reset the identity's generation record to 0 — a fresh join is the
	// authoritative generation reset, so a re-joined node's gen-0 cert renews
	// cleanly and an old cloned cert becomes anomalous. Failing here fails the
	// join (Internal) so the agent retries rather than proceed with no record.
	if err := gen.Reset(ctx, s.b, id.String()); err != nil {
		log.Printf("join method=token host_id=%q result=error reason=gen_reset", req.HostId)
		return nil, status.Error(codes.Internal, "join failed")
	}
	// 6. SSH host cert over the same key the X.509 host cert certified (csr.PublicKey),
	// plus the SSH User CA public key so the node can trust user certs it will serve.
	sshHostPub, err := ssh.NewPublicKey(csr.PublicKey)
	if err != nil {
		log.Printf("join method=token host_id=%q result=error reason=ssh_pub", req.HostId)
		return nil, status.Error(codes.Internal, "issuance failed")
	}
	sshCert, err := s.ca.SignSSHHost(sshHostPub, req.HostId, 24*time.Hour)
	if err != nil {
		log.Printf("join method=token host_id=%q result=error reason=ssh_sign", req.HostId)
		return nil, status.Error(codes.Internal, "issuance failed")
	}
	sshUserCA, err := s.ca.SSHUserCAAuthorizedKey()
	if err != nil {
		log.Printf("join method=token host_id=%q result=error reason=ssh_user_ca", req.HostId)
		return nil, status.Error(codes.Internal, "issuance failed")
	}
	log.Printf("join method=token host_id=%q token_id=%q spiffe=%s result=ok", req.HostId, tokID, id.String())
	return &apiv1.JoinResponse{
		CertPem: bundle.CertPEM, ChainPem: bundle.ChainPEM, CaBundlePem: s.ca.TrustBundlePEM(),
		SshHostCert: ssh.MarshalAuthorizedKey(sshCert), SshUserCa: sshUserCA,
	}, nil
}
