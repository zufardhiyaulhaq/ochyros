// internal/telemetry/telemetry_test.go
package telemetry

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

func TestMetricsAndEndpoints(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)
	m.Reconnects.WithLabelValues("tunnel_dropped").Inc()
	m.TunnelUp.WithLabelValues("quic").Set(1)

	srv := DebugServer("127.0.0.1:0", reg)
	ts := httptest.NewServer(srv.Handler)
	defer ts.Close()

	resp, _ := http.Get(ts.URL + "/healthz")
	if resp.StatusCode != 200 {
		t.Fatalf("/healthz = %d", resp.StatusCode)
	}
	mr, _ := http.Get(ts.URL + "/metrics")
	body := make([]byte, 4096)
	n, _ := mr.Body.Read(body)
	if !strings.Contains(string(body[:n]), "ochyros_tunnel_reconnects_total") {
		t.Fatal("metric not exported")
	}
}
