package main

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"
)

// Config holds every tunable. Each field maps to a command line flag, and each
// flag can also be set through an environment variable (RESOLVD_<FLAG_NAME>).
type Config struct {
	Listen        []string
	DoTListen     string
	DoHListen     string
	DoHPath       string
	DoHTrustProxy bool
	TLSCert       string
	TLSKey        string
	MetricsListen string

	Allow     []netip.Prefix
	RateLimit float64
	RateBurst int
	MaxTCP    int

	CacheSize      int
	MinTTL         time.Duration
	MaxTTL         time.Duration
	NegMaxTTL      time.Duration
	ServfailTTL    time.Duration
	ServeStale     time.Duration
	Prefetch       bool
	UDPSize        uint16
	RequestTimeout time.Duration

	QnameMin        bool
	Use0x20         bool
	UpstreamIPv6    bool
	AllowPrivateNS  bool
	UpstreamTimeout time.Duration
	MaxUpstream     int
	RootHintsFile   string

	LogLevel    string
	LogFormat   string
	QueryLog    bool
	HealthCheck bool
}

const defaultAllow = "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,169.254.0.0/16,fc00::/7,fe80::/10"

func loadConfig(args []string) (*Config, error) {
	c := &Config{}
	fs := flag.NewFlagSet("resolvd", flag.ContinueOnError)
	var listen, allow string
	var udpSize int

	fs.StringVar(&listen, "listen", ":53", "comma separated UDP+TCP listen addresses")
	fs.StringVar(&c.DoTListen, "dot-listen", "", "DNS-over-TLS listen address, e.g. :853 (needs -tls-cert/-tls-key)")
	fs.StringVar(&c.DoHListen, "doh-listen", "", "DNS-over-HTTPS listen address, e.g. :443 (TLS if -tls-cert is set, plain HTTP otherwise)")
	fs.StringVar(&c.DoHPath, "doh-path", "/dns-query", "DNS-over-HTTPS URL path")
	fs.BoolVar(&c.DoHTrustProxy, "doh-trust-proxy", false, "take the client IP from X-Forwarded-For (only behind a trusted reverse proxy)")
	fs.StringVar(&c.TLSCert, "tls-cert", "", "TLS certificate (PEM), reloaded automatically when the file changes")
	fs.StringVar(&c.TLSKey, "tls-key", "", "TLS private key (PEM)")
	fs.StringVar(&c.MetricsListen, "metrics-listen", "127.0.0.1:9153", "Prometheus /metrics and /healthz address (empty disables)")

	fs.StringVar(&allow, "allow", defaultAllow, "comma separated CIDRs allowed to query; use 0.0.0.0/0,::/0 to run an open resolver")
	fs.Float64Var(&c.RateLimit, "rate-limit", 200, "max queries per second per client (IPv6 clients are grouped by /64); 0 disables")
	fs.IntVar(&c.RateBurst, "rate-burst", 400, "rate limiter burst size")
	fs.IntVar(&c.MaxTCP, "max-tcp-conns", 1000, "max concurrent TCP/TLS/DoH connections per listener")

	fs.IntVar(&c.CacheSize, "cache-size", 100000, "max cached answers")
	fs.DurationVar(&c.MinTTL, "min-ttl", 0, "floor applied to record TTLs")
	fs.DurationVar(&c.MaxTTL, "max-ttl", 24*time.Hour, "ceiling applied to record TTLs")
	fs.DurationVar(&c.NegMaxTTL, "neg-max-ttl", time.Hour, "ceiling for negative (NXDOMAIN/NODATA) caching, RFC 2308")
	fs.DurationVar(&c.ServfailTTL, "servfail-ttl", 5*time.Second, "how long a resolution failure is remembered")
	fs.DurationVar(&c.ServeStale, "serve-stale", 24*time.Hour, "serve expired answers up to this long when upstream is unreachable, RFC 8767 (0 disables)")
	fs.BoolVar(&c.Prefetch, "prefetch", true, "refresh popular entries shortly before they expire")
	fs.IntVar(&udpSize, "udp-size", 1232, "advertised EDNS0 UDP payload size (DNS flag day 2020 value)")
	fs.DurationVar(&c.RequestTimeout, "request-timeout", 5*time.Second, "overall deadline for one client query")

	fs.BoolVar(&c.QnameMin, "qname-min", true, "QNAME minimisation, RFC 9156 (falls back to full names for broken servers)")
	fs.BoolVar(&c.Use0x20, "0x20", false, "randomise query name case as extra anti-spoofing (breaks a few non-compliant servers)")
	fs.BoolVar(&c.UpstreamIPv6, "upstream-ipv6", false, "talk to authoritative servers over IPv6 (enable only with working IPv6)")
	fs.BoolVar(&c.AllowPrivateNS, "allow-private-upstream", false, "allow querying loopback/private/link-local nameserver addresses (off by default)")
	fs.DurationVar(&c.UpstreamTimeout, "upstream-timeout", 2*time.Second, "timeout for one upstream attempt")
	fs.IntVar(&c.MaxUpstream, "max-upstream-queries", 64, "upstream query budget for a single client query")
	fs.StringVar(&c.RootHintsFile, "root-hints", "", "optional root hints file in zone format (built-in hints used otherwise)")

	fs.StringVar(&c.LogLevel, "log-level", "info", "debug, info, warn or error")
	fs.StringVar(&c.LogFormat, "log-format", "text", "text or json")
	fs.BoolVar(&c.QueryLog, "query-log", false, "log every query at info level")
	fs.BoolVar(&c.HealthCheck, "healthcheck", false, "probe /healthz on the metrics address and exit (for container healthchecks)")

	if err := fs.Parse(args); err != nil {
		return nil, err
	}

	// Environment variables fill in anything not given on the command line.
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	var envErr error
	fs.VisitAll(func(f *flag.Flag) {
		if set[f.Name] {
			return
		}
		key := "RESOLVD_" + strings.ToUpper(strings.NewReplacer("-", "_").Replace(f.Name))
		if v, ok := os.LookupEnv(key); ok && v != "" {
			if err := fs.Set(f.Name, v); err != nil && envErr == nil {
				envErr = fmt.Errorf("%s: %w", key, err)
			}
		}
	})
	if envErr != nil {
		return nil, envErr
	}

	c.Listen = splitList(listen)
	if udpSize < 512 || udpSize > 4096 {
		return nil, fmt.Errorf("-udp-size must be between 512 and 4096")
	}
	c.UDPSize = uint16(udpSize)
	for _, s := range splitList(allow) {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("-allow: %w", err)
		}
		c.Allow = append(c.Allow, p.Masked())
	}
	if (c.DoTListen != "") && (c.TLSCert == "" || c.TLSKey == "") {
		return nil, fmt.Errorf("-dot-listen requires -tls-cert and -tls-key")
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return nil, fmt.Errorf("-tls-cert and -tls-key must be given together")
	}
	if c.CacheSize < 1000 {
		return nil, fmt.Errorf("-cache-size must be at least 1000")
	}
	return c, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
