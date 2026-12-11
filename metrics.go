package main

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

var metricHelp = map[string]string{
	"resolvd_queries_total":          "Client queries received, by transport.",
	"resolvd_responses_total":        "Responses sent, by rcode.",
	"resolvd_refused_total":          "Queries refused, by reason.",
	"resolvd_ratelimited_total":      "Queries dropped or refused by the rate limiter.",
	"resolvd_cache_total":            "Cache lookups, by result (hit, miss, stale).",
	"resolvd_prefetch_total":         "Background cache refreshes.",
	"resolvd_upstream_queries_total": "Queries sent to authoritative servers.",
	"resolvd_upstream_errors_total":  "Upstream exchanges that failed (timeout, mismatch).",
	"resolvd_upstream_lame_total":    "Upstream replies rejected as lame, refused or SERVFAIL.",
}

type gauge struct {
	name, help string
	fn         func() float64
}

// Metrics is a small dependency-free Prometheus text exposition.
type Metrics struct {
	counters sync.Map // full series name -> *atomic.Uint64
	gauges   []gauge
	bounds   []float64
	buckets  []atomic.Uint64
	sumMicro atomic.Uint64
	count    atomic.Uint64
}

func NewMetrics() *Metrics {
	b := []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5}
	return &Metrics{bounds: b, buckets: make([]atomic.Uint64, len(b))}
}

func (m *Metrics) Inc(name string, labels ...string) {
	key := name
	if len(labels) >= 2 {
		var b strings.Builder
		b.WriteString(name)
		b.WriteByte('{')
		for i := 0; i+1 < len(labels); i += 2 {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, "%s=%q", labels[i], labels[i+1])
		}
		b.WriteByte('}')
		key = b.String()
	}
	v, ok := m.counters.Load(key)
	if !ok {
		v, _ = m.counters.LoadOrStore(key, new(atomic.Uint64))
	}
	v.(*atomic.Uint64).Add(1)
}

func (m *Metrics) AddGauge(name, help string, fn func() float64) {
	m.gauges = append(m.gauges, gauge{name, help, fn})
}

// Observe records the time (seconds) taken to answer one client query.
func (m *Metrics) Observe(seconds float64) {
	for i, ub := range m.bounds {
		if seconds <= ub {
			m.buckets[i].Add(1)
		}
	}
	m.count.Add(1)
	m.sumMicro.Add(uint64(seconds * 1e6))
}

func (m *Metrics) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		m.write(w)
	})
	return mux
}

func (m *Metrics) write(w http.ResponseWriter) {
	var keys []string
	m.counters.Range(func(k, _ any) bool { keys = append(keys, k.(string)); return true })
	sort.Strings(keys)
	last := ""
	for _, k := range keys {
		base := k
		if i := strings.IndexByte(k, '{'); i >= 0 {
			base = k[:i]
		}
		if base != last {
			fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n", base, metricHelp[base], base)
			last = base
		}
		v, _ := m.counters.Load(k)
		fmt.Fprintf(w, "%s %d\n", k, v.(*atomic.Uint64).Load())
	}
	for _, g := range m.gauges {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n%s %g\n", g.name, g.help, g.name, g.name, g.fn())
	}
	fmt.Fprint(w, "# HELP resolvd_query_duration_seconds Time to answer a client query.\n# TYPE resolvd_query_duration_seconds histogram\n")
	for i, ub := range m.bounds {
		fmt.Fprintf(w, "resolvd_query_duration_seconds_bucket{le=\"%g\"} %d\n", ub, m.buckets[i].Load())
	}
	n := m.count.Load()
	fmt.Fprintf(w, "resolvd_query_duration_seconds_bucket{le=\"+Inf\"} %d\n", n)
	fmt.Fprintf(w, "resolvd_query_duration_seconds_sum %g\n", float64(m.sumMicro.Load())/1e6)
	fmt.Fprintf(w, "resolvd_query_duration_seconds_count %d\n", n)
}
