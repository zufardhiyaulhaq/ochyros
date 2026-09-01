// internal/auth/server.go
package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"github.com/zufardhiyaulhaq/ochyros/internal/backend"
	"github.com/zufardhiyaulhaq/ochyros/internal/ca"
	"github.com/zufardhiyaulhaq/ochyros/internal/identity"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// ServerTLS builds the control-plane's server-side TLS config: it presents
// serverCertPEM/serverKeyPEM and requires + verifies the client certificate
// against caObj's trust bundle.
func ServerTLS(caObj *ca.CA, serverCertPEM, serverKeyPEM []byte) (*tls.Config, error) {
	cert, err := tls.X509KeyPair(serverCertPEM, serverKeyPEM)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	for _, c := range caObj.TrustBundle() {
		pool.AddCert(c)
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert},
		ClientAuth:       tls.RequireAndVerifyClientCert,
		ClientCAs:        pool,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}, nil
}

// New builds the mTLS gRPC control-plane server: ResourceService and
// WatchService registered, transport credentials from serverTLS (built via
// ServerTLS).
func New(b backend.Backend, caObj *ca.CA, serverTLS *tls.Config) *grpc.Server {
	s := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)))
	apiv1.RegisterResourceServiceServer(s, &resourceSvc{b: b})
	apiv1.RegisterWatchServiceServer(s, &watchSvc{b: b})
	apiv1.RegisterRenewServiceServer(s, &renewSvc{b: b, ca: caObj})
	return s
}

// CallerSpiffeID extracts the verified peer's SPIFFE ID from the gRPC context.
func CallerSpiffeID(ctx context.Context) (identity.SpiffeID, bool) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return identity.SpiffeID{}, false
	}
	ti, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(ti.State.VerifiedChains) == 0 || len(ti.State.VerifiedChains[0]) == 0 {
		return identity.SpiffeID{}, false
	}
	leaf := ti.State.VerifiedChains[0][0]
	if len(leaf.URIs) != 1 {
		return identity.SpiffeID{}, false
	}
	id, err := identity.ParseSpiffeID(leaf.URIs[0])
	return id, err == nil
}

// authorize: M2a — any caller with a valid cert (verified by mTLS) is allowed.
func authorize(ctx context.Context) error {
	if _, ok := CallerSpiffeID(ctx); !ok {
		return status.Error(codes.Unauthenticated, "no verified client identity")
	}
	return nil
}

type resourceSvc struct {
	apiv1.UnimplementedResourceServiceServer
	b backend.Backend
}

func (r *resourceSvc) Apply(ctx context.Context, req *apiv1.ApplyRequest) (*apiv1.ApplyResponse, error) {
	if err := authorize(ctx); err != nil {
		return nil, err
	}
	in := req.Resource
	out, err := r.b.Apply(ctx, backend.Resource{Kind: in.Kind, Name: in.Name, Spec: in.Spec}, req.ExpectedRevision)
	if err != nil {
		return nil, toStatus(err)
	}
	return &apiv1.ApplyResponse{Resource: &apiv1.Resource{Kind: out.Kind, Name: out.Name, Spec: out.Spec, Revision: out.Revision}}, nil
}

func (r *resourceSvc) Get(ctx context.Context, req *apiv1.GetRequest) (*apiv1.GetResponse, error) {
	if err := authorize(ctx); err != nil {
		return nil, err
	}
	out, err := r.b.Get(ctx, req.Kind, req.Name)
	if err != nil {
		return nil, toStatus(err)
	}
	return &apiv1.GetResponse{Resource: &apiv1.Resource{Kind: out.Kind, Name: out.Name, Spec: out.Spec, Revision: out.Revision}}, nil
}

func (r *resourceSvc) Delete(ctx context.Context, req *apiv1.DeleteRequest) (*apiv1.DeleteResponse, error) {
	if err := authorize(ctx); err != nil {
		return nil, err
	}
	if err := r.b.Delete(ctx, req.Kind, req.Name, req.ExpectedRevision); err != nil {
		return nil, toStatus(err)
	}
	return &apiv1.DeleteResponse{}, nil
}

func (r *resourceSvc) List(ctx context.Context, req *apiv1.ListRequest) (*apiv1.ListResponse, error) {
	if err := authorize(ctx); err != nil {
		return nil, err
	}
	rs, err := r.b.List(ctx, req.Kind)
	if err != nil {
		return nil, toStatus(err)
	}
	out := &apiv1.ListResponse{}
	for _, x := range rs {
		out.Resources = append(out.Resources, &apiv1.Resource{Kind: x.Kind, Name: x.Name, Spec: x.Spec, Revision: x.Revision})
	}
	return out, nil
}

type watchSvc struct {
	apiv1.UnimplementedWatchServiceServer
	b backend.Backend
}

func (w *watchSvc) Watch(req *apiv1.WatchRequest, stream apiv1.WatchService_WatchServer) error {
	if err := authorize(stream.Context()); err != nil {
		return err
	}
	_, ch, err := w.b.Watch(stream.Context(), req.Kinds, req.SinceRevision)
	if err != nil {
		return toStatus(err)
	}
	// Flush a header now that the backend is subscribed and the cursor is
	// fixed: this signals "watch established" so a client can synchronize
	// on it before making a change it wants delivered live. Without this,
	// gRPC only sends headers lazily (on the first message), and no message
	// is sent until a change occurs — which would deadlock a client that
	// waits for the header before applying. Transparent to ochctl watch,
	// which just ranges Recv(); an early header is normal gRPC.
	if err := stream.SendHeader(metadata.MD{}); err != nil {
		return err
	}
	for c := range ch {
		if err := stream.Send(&apiv1.WatchEvent{Change: &apiv1.Change{
			Revision: c.Revision, Kind: c.Kind, Name: c.Name, Value: c.Value, Deleted: c.Deleted}}); err != nil {
			return err
		}
	}
	return nil
}

func toStatus(err error) error {
	var conflict *backend.ErrConflict
	switch {
	case err == nil:
		return nil
	case errors.As(err, &conflict):
		return status.Errorf(codes.Aborted, "conflict: current revision %d", conflict.Current.Revision)
	case errors.Is(err, backend.ErrNotFound):
		return status.Error(codes.NotFound, "not found")
	default:
		return status.Error(codes.Internal, fmt.Sprintf("%v", err))
	}
}
