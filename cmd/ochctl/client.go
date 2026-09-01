// cmd/ochctl/client.go
package main

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"

	apiv1 "github.com/zufardhiyaulhaq/ochyros/internal/api/ochyros/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func dial(addr, credDir, serverName string) (*grpc.ClientConn, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(credDir, "admin.crt"), filepath.Join(credDir, "admin.key"))
	if err != nil {
		return nil, err
	}
	caPEM, err := os.ReadFile(filepath.Join(credDir, "ca.crt"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	tc := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert},
		RootCAs:          pool,
		ServerName:       serverName, // "localhost" (auth server cert carries this DNS SAN in M2a)
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
	return grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(tc)))
}

func resourceClient(c *grpc.ClientConn) apiv1.ResourceServiceClient {
	return apiv1.NewResourceServiceClient(c)
}
func watchClient(c *grpc.ClientConn) apiv1.WatchServiceClient { return apiv1.NewWatchServiceClient(c) }
