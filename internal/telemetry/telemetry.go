// internal/telemetry/telemetry.go
package telemetry

import (
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type Metrics struct {
	TunnelUp    *prometheus.GaugeVec
	Reconnects  *prometheus.CounterVec
	Fallback    *prometheus.CounterVec
	StreamsOpen prometheus.Gauge

	SSHSessions        *prometheus.CounterVec // label: result (ok|denied|error)
	SSHSessionsActive  prometheus.Gauge
	SSHSessionDuration prometheus.Histogram

	NativeSessions        *prometheus.CounterVec // label: result (ok|denied|error)
	NativeSessionsActive  prometheus.Gauge
	NativeSessionDuration prometheus.Histogram
}

func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		TunnelUp: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "ochyros_tunnel_up", Help: "1 if a tunnel is up, per transport",
		}, []string{"transport"}),
		Reconnects: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ochyros_tunnel_reconnects_total", Help: "tunnel reconnects",
		}, []string{"reason"}),
		Fallback: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ochyros_transport_fallback_total", Help: "transport fallbacks",
		}, []string{"from", "to"}),
		StreamsOpen: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "ochyros_tunnel_streams_open", Help: "open streams",
		}),
		SSHSessions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ochyros_ssh_sessions_total", Help: "ssh sessions by result",
		}, []string{"result"}),
		SSHSessionsActive: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "ochyros_ssh_sessions_active", Help: "active ssh sessions",
		}),
		SSHSessionDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name: "ochyros_ssh_session_duration_seconds", Help: "ssh session duration", Buckets: prometheus.DefBuckets,
		}),
		NativeSessions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ochyros_native_sessions_total", Help: "native sessions by result",
		}, []string{"result"}),
		NativeSessionsActive: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "ochyros_native_sessions_active", Help: "active native sessions",
		}),
		NativeSessionDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name: "ochyros_native_session_duration_seconds", Help: "native session duration", Buckets: prometheus.DefBuckets,
		}),
	}
	reg.MustRegister(m.TunnelUp, m.Reconnects, m.Fallback, m.StreamsOpen,
		m.SSHSessions, m.SSHSessionsActive, m.SSHSessionDuration,
		m.NativeSessions, m.NativeSessionsActive, m.NativeSessionDuration)
	return m
}

func DebugServer(addr string, reg *prometheus.Registry) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	return &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
}

func SetupLogging() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
}
