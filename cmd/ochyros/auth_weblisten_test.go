package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

func TestAuthWebListenServesLoginStart(t *testing.T) {
	dir := t.TempDir()
	mtls, join, web := freePort(t), freePort(t), freePort(t)
	cmd := newAuthCmd()
	cmd.SetArgs([]string{
		"--trust-domain", "example.test",
		"--data", filepath.Join(dir, "d.db"),
		"--ca-dir", filepath.Join(dir, "ca"),
		"--bootstrap-out", filepath.Join(dir, "boot"),
		"--listen", mtls,
		"--join-listen", join,
		"--web-listen", web,
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- cmd.ExecuteContext(ctx) }()

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var resp *http.Response
	var err error
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		if resp, err = client.Get("http://" + web + "/login/start"); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		cancel()
		t.Fatalf("web listener never came up: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		cancel()
		t.Fatalf("GET /login/start (no params) want 400, got %d", resp.StatusCode)
	}
	cancel()
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("auth returned error: %v", err)
	}
}
