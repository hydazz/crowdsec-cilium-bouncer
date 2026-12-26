package bouncer

import (
	"net/http"
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type metrics struct {
	ready    atomic.Bool
	prefixes prometheus.Gauge
	success  prometheus.Gauge
	failures prometheus.Counter
	writes   prometheus.Counter
	registry *prometheus.Registry
}

func newMetrics() *metrics {
	const ns = "crowdsec_cilium_bouncer"
	m := &metrics{
		registry: prometheus.NewRegistry(),
		prefixes: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: ns, Name: "prefixes", Help: "Unique prefixes at the last successful sync.",
		}),
		success: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: ns, Name: "last_success_timestamp_seconds", Help: "Unix time of the last successful sync.",
		}),
		failures: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: ns, Name: "sync_errors_total", Help: "Failed syncs.",
		}),
		writes: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: ns, Name: "group_writes_total", Help: "Successful CIDR group writes.",
		}),
	}
	m.registry.MustRegister(m.prefixes, m.success, m.failures, m.writes)
	return m
}

func (m *metrics) record(prefixes, writes int, err error) {
	m.ready.Store(err == nil)
	m.writes.Add(float64(writes))
	if err != nil {
		m.failures.Inc()
		return
	}
	m.prefixes.Set(float64(prefixes))
	m.success.SetToCurrentTime()
}

// Handler serves probes and Prometheus metrics.
func (b *Bouncer) Handler() http.Handler {
	m := b.metrics
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{}))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !m.ready.Load() {
			http.Error(w, "waiting for a successful sync", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	return mux
}
