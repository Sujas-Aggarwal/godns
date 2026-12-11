// resolvd is a self-hostable recursive DNS resolver.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	cfg, err := loadConfig(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "resolvd:", err)
		os.Exit(2)
	}
	if cfg.HealthCheck {
		os.Exit(healthcheck(cfg))
	}

	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(cfg.LogLevel)); err != nil {
		fmt.Fprintln(os.Stderr, "resolvd: bad -log-level")
		os.Exit(2)
	}
	opts := &slog.HandlerOptions{Level: lvl}
	var h slog.Handler = slog.NewTextHandler(os.Stderr, opts)
	if cfg.LogFormat == "json" {
		h = slog.NewJSONHandler(os.Stderr, opts)
	}
	log := slog.New(h)

	if err := run(cfg, log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(cfg *Config, log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	met := NewMetrics()
	res, err := NewResolver(cfg, log, met)
	if err != nil {
		return err
	}
	met.AddGauge("resolvd_cache_entries", "Entries in the answer cache.", func() float64 { return float64(res.cache.Len()) })
	met.AddGauge("resolvd_delegation_entries", "Cached zone delegations.", func() float64 { return float64(res.deleg.Len()) })
	srv := NewServer(cfg, log, res, met)

	if len(cfg.Allow) > 0 && openToWorld(cfg) {
		log.Warn("resolver is open to the whole Internet; make sure rate limiting is on and consider firewalling it")
	}

	// background housekeeping
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				res.cache.Sweep()
				srv.limiter.Sweep()
			}
		}
	}()

	var metricsSrv *http.Server
	if cfg.MetricsListen != "" {
		metricsSrv = &http.Server{Addr: cfg.MetricsListen, Handler: met.Handler(), ReadHeaderTimeout: 5 * time.Second}
		go func() {
			if err := metricsSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Error("metrics server", "err", err)
			}
		}()
		log.Info("metrics", "addr", cfg.MetricsListen)
	}

	log.Info("resolvd starting", "qname_min", cfg.QnameMin, "serve_stale", cfg.ServeStale, "cache_size", cfg.CacheSize)
	err = srv.Run(ctx)
	if metricsSrv != nil {
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		metricsSrv.Shutdown(sctx)
		cancel()
	}
	log.Info("resolvd stopped")
	return err
}

func openToWorld(cfg *Config) bool {
	for _, p := range cfg.Allow {
		if p.Bits() == 0 {
			return true
		}
	}
	return false
}

func healthcheck(cfg *Config) int {
	if cfg.MetricsListen == "" {
		fmt.Fprintln(os.Stderr, "healthcheck needs -metrics-listen")
		return 2
	}
	_, port, err := net.SplitHostPort(cfg.MetricsListen)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	c := http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://" + net.JoinHostPort("127.0.0.1", port) + "/healthz")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
