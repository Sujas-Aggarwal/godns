package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// Server is the client-facing side: UDP, TCP, DNS-over-TLS and DNS-over-HTTPS
// front ends sharing one policy pipeline (ACL, rate limit, validation).
type Server struct {
	cfg     *Config
	log     *slog.Logger
	res     *Resolver
	met     *Metrics
	limiter *rateLimiter
	rot     atomic.Uint32
}

func NewServer(cfg *Config, log *slog.Logger, res *Resolver, met *Metrics) *Server {
	return &Server{cfg: cfg, log: log, res: res, met: met, limiter: newRateLimiter(cfg.RateLimit, cfg.RateBurst)}
}

func (s *Server) permitted(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range s.cfg.Allow {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// process applies policy and resolves one request. It returns nil when the
// request should be silently dropped.
func (s *Server) process(req *dns.Msg, client netip.Addr, transport string) *dns.Msg {
	start := time.Now()
	s.met.Inc("resolvd_queries_total", "transport", transport)

	if req.Response {
		return nil // never answer answers (reflection loops)
	}
	if !s.permitted(client) {
		s.met.Inc("resolvd_refused_total", "reason", "acl")
		return s.errorReply(req, dns.RcodeRefused)
	}
	if !s.limiter.Allow(client) {
		s.met.Inc("resolvd_ratelimited_total")
		if transport == "udp" {
			return nil // UDP source addresses can be forged: stay silent
		}
		return s.errorReply(req, dns.RcodeRefused)
	}
	if req.Opcode != dns.OpcodeQuery {
		return s.errorReply(req, dns.RcodeNotImplemented)
	}
	if len(req.Question) != 1 {
		return s.errorReply(req, dns.RcodeFormatError)
	}
	opt := req.IsEdns0()
	if opt != nil && opt.Version() != 0 {
		return s.errorReply(req, dns.RcodeBadVers)
	}
	q := req.Question[0]
	if q.Qclass != dns.ClassINET {
		s.met.Inc("resolvd_refused_total", "reason", "class")
		return s.errorReply(req, dns.RcodeRefused)
	}
	switch q.Qtype {
	case dns.TypeAXFR, dns.TypeIXFR:
		s.met.Inc("resolvd_refused_total", "reason", "transfer")
		return s.errorReply(req, dns.RcodeRefused)
	case dns.TypeOPT, dns.TypeTSIG, dns.TypeTKEY:
		return s.errorReply(req, dns.RcodeFormatError)
	}
	if !req.RecursionDesired {
		// Answering RD=0 from the cache would let anyone snoop on our users.
		s.met.Inc("resolvd_refused_total", "reason", "no_rd")
		return s.errorReply(req, dns.RcodeRefused)
	}

	do := opt != nil && opt.Do()
	var result Result
	if q.Qtype == dns.TypeANY {
		// RFC 8482: do not fan out an ANY query; answer minimally.
		m := new(dns.Msg)
		m.Answer = []dns.RR{&dns.HINFO{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeHINFO, Class: dns.ClassINET, Ttl: 3600},
			Cpu: "RFC8482",
		}}
		result = Result{Msg: m, Source: "synthetic"}
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), s.cfg.RequestTimeout)
		result = s.res.Resolve(ctx, q.Name, q.Qtype, do)
		cancel()
	}

	reply := s.buildReply(req, q, opt, do, result)
	elapsed := time.Since(start)
	s.met.Inc("resolvd_responses_total", "rcode", dns.RcodeToString[reply.Rcode])
	s.met.Observe(elapsed.Seconds())

	lvl := slog.LevelDebug
	if s.cfg.QueryLog {
		lvl = slog.LevelInfo
	}
	s.log.Log(context.Background(), lvl, "query",
		"client", client.String(), "transport", transport, "name", q.Name,
		"type", dns.TypeToString[q.Qtype], "rcode", dns.RcodeToString[reply.Rcode],
		"source", result.Source, "ms", float64(elapsed.Microseconds())/1000)
	return reply
}

func (s *Server) buildReply(req *dns.Msg, q dns.Question, opt *dns.OPT, do bool, res Result) *dns.Msg {
	reply := new(dns.Msg)
	reply.SetReply(req)
	reply.RecursionAvailable = true
	reply.Compress = true
	reply.Rcode = res.Msg.Rcode
	reply.Answer = res.Msg.Answer
	reply.Ns = res.Msg.Ns

	// Echo the client's spelling of the name (0x20 clients rely on this).
	for _, rr := range reply.Answer {
		if h := rr.Header(); strings.EqualFold(h.Name, q.Name) {
			h.Name = q.Name
		}
	}
	rotateRRsets(reply.Answer, s.rot.Add(1))

	if opt != nil {
		reply.SetEdns0(s.cfg.UDPSize, do)
		if res.EDE != 0 {
			o := reply.IsEdns0()
			o.Option = append(o.Option, &dns.EDNS0_EDE{InfoCode: res.EDE})
		}
	}
	// AD is never set: this resolver does not validate DNSSEC.
	return reply
}

func (s *Server) errorReply(req *dns.Msg, rcode int) *dns.Msg {
	m := new(dns.Msg)
	m.SetRcode(req, rcode)
	m.RecursionAvailable = true
	if rcode == dns.RcodeBadVers || req.IsEdns0() != nil {
		m.SetEdns0(s.cfg.UDPSize, false)
	}
	s.met.Inc("resolvd_responses_total", "rcode", dns.RcodeToString[rcode])
	return m
}

// rotateRRsets round-robins A/AAAA sets so load spreads over all addresses.
func rotateRRsets(rrs []dns.RR, shift uint32) {
	for i := 0; i < len(rrs); {
		h := rrs[i].Header()
		j := i + 1
		for j < len(rrs) && rrs[j].Header().Rrtype == h.Rrtype && rrs[j].Header().Name == h.Name {
			j++
		}
		n := j - i
		if n > 1 && (h.Rrtype == dns.TypeA || h.Rrtype == dns.TypeAAAA) {
			if k := int(shift % uint32(n)); k > 0 {
				tmp := append([]dns.RR(nil), rrs[i:j]...)
				for x := range tmp {
					rrs[i+x] = tmp[(x+k)%n]
				}
			}
		}
		i = j
	}
}

func addrFromNet(a net.Addr) netip.Addr {
	switch v := a.(type) {
	case *net.UDPAddr:
		ip, _ := netip.AddrFromSlice(v.IP)
		return ip.Unmap()
	case *net.TCPAddr:
		ip, _ := netip.AddrFromSlice(v.IP)
		return ip.Unmap()
	}
	if ap, err := netip.ParseAddrPort(a.String()); err == nil {
		return ap.Addr().Unmap()
	}
	return netip.Addr{}
}

func (s *Server) udpLimit(req *dns.Msg) int {
	size := 512
	if opt := req.IsEdns0(); opt != nil {
		size = int(opt.UDPSize())
		if size < 512 {
			size = 512
		}
		if size > int(s.cfg.UDPSize) {
			size = int(s.cfg.UDPSize)
		}
	}
	return size
}

func (s *Server) dnsHandler(transport string) dns.HandlerFunc {
	return func(w dns.ResponseWriter, req *dns.Msg) {
		defer func() {
			if rec := recover(); rec != nil {
				s.log.Error("panic while handling query", "panic", rec)
			}
		}()
		reply := s.process(req, addrFromNet(w.RemoteAddr()), transport)
		if reply == nil {
			return
		}
		if transport == "udp" {
			reply.Truncate(s.udpLimit(req))
		}
		if err := w.WriteMsg(reply); err != nil {
			s.log.Debug("write failed", "transport", transport, "err", err)
		}
	}
}

// ---------------------------------------------------------------------- DoH

func (s *Server) dohHandler(w http.ResponseWriter, r *http.Request) {
	var wire []byte
	switch r.Method {
	case http.MethodGet:
		b, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		if err != nil || len(b) == 0 {
			http.Error(w, "bad dns parameter", http.StatusBadRequest)
			return
		}
		wire = b
	case http.MethodPost:
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/dns-message") {
			http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
			return
		}
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 65535))
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		wire = b
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	req := new(dns.Msg)
	if err := req.Unpack(wire); err != nil {
		http.Error(w, "bad dns message", http.StatusBadRequest)
		return
	}
	reply := s.process(req, s.httpClient(r), "doh")
	if reply == nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	out, err := reply.Pack()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Header().Set("Cache-Control", fmt.Sprintf("max-age=%d", replyMinTTL(reply)))
	w.Write(out)
}

func (s *Server) httpClient(r *http.Request) netip.Addr {
	if s.cfg.DoHTrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if a, err := netip.ParseAddr(first); err == nil {
				return a.Unmap()
			}
		}
	}
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		return ap.Addr().Unmap()
	}
	return netip.Addr{}
}

func replyMinTTL(m *dns.Msg) uint32 {
	min := uint32(0)
	first := true
	for _, sec := range [][]dns.RR{m.Answer, m.Ns} {
		for _, rr := range sec {
			if t := rr.Header().Ttl; first || t < min {
				min, first = t, false
			}
		}
	}
	return min
}

// ---------------------------------------------------------------------- run

func (s *Server) Run(ctx context.Context) error {
	var dnsSrvs []*dns.Server
	var httpSrvs []*http.Server
	var closers []io.Closer
	errc := make(chan error, 16)

	abort := func(err error) error {
		for _, c := range closers {
			c.Close()
		}
		return err
	}
	serveDNS := func(srv *dns.Server, label string) {
		dnsSrvs = append(dnsSrvs, srv)
		go func() {
			if err := srv.ActivateAndServe(); err != nil {
				errc <- fmt.Errorf("%s: %w", label, err)
			}
		}()
	}
	timeouts := func(srv *dns.Server) *dns.Server {
		srv.ReadTimeout = 5 * time.Second
		srv.WriteTimeout = 5 * time.Second
		srv.IdleTimeout = func() time.Duration { return 10 * time.Second }
		srv.MaxTCPQueries = 256
		return srv
	}

	for _, addr := range s.cfg.Listen {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return abort(err)
		}
		closers = append(closers, pc)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return abort(err)
		}
		closers = append(closers, ln)
		serveDNS(&dns.Server{PacketConn: pc, Net: "udp", Handler: s.dnsHandler("udp"), UDPSize: 4096}, "udp "+addr)
		serveDNS(timeouts(&dns.Server{Listener: newLimitedListener(ln, s.cfg.MaxTCP), Net: "tcp", Handler: s.dnsHandler("tcp")}), "tcp "+addr)
		s.log.Info("listening", "addr", addr, "proto", "udp+tcp")
	}

	var tlsConf *tls.Config
	if s.cfg.TLSCert != "" {
		cr := &certReloader{certFile: s.cfg.TLSCert, keyFile: s.cfg.TLSKey}
		if _, err := cr.GetCertificate(nil); err != nil {
			return abort(fmt.Errorf("loading TLS certificate: %w", err))
		}
		tlsConf = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: cr.GetCertificate}
	}

	if s.cfg.DoTListen != "" {
		ln, err := net.Listen("tcp", s.cfg.DoTListen)
		if err != nil {
			return abort(err)
		}
		closers = append(closers, ln)
		tl := tls.NewListener(newLimitedListener(ln, s.cfg.MaxTCP), tlsConf.Clone())
		serveDNS(timeouts(&dns.Server{Listener: tl, Net: "tcp", Handler: s.dnsHandler("dot")}), "dot "+s.cfg.DoTListen)
		s.log.Info("listening", "addr", s.cfg.DoTListen, "proto", "dot")
	}

	if s.cfg.DoHListen != "" {
		ln, err := net.Listen("tcp", s.cfg.DoHListen)
		if err != nil {
			return abort(err)
		}
		closers = append(closers, ln)
		mux := http.NewServeMux()
		mux.HandleFunc(s.cfg.DoHPath, s.dohHandler)
		hs := &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		limited := newLimitedListener(ln, s.cfg.MaxTCP)
		httpSrvs = append(httpSrvs, hs)
		if tlsConf != nil {
			hs.TLSConfig = tlsConf.Clone()
			go func() {
				if err := hs.ServeTLS(limited, "", ""); err != nil && err != http.ErrServerClosed {
					errc <- fmt.Errorf("doh: %w", err)
				}
			}()
		} else {
			go func() {
				if err := hs.Serve(limited); err != nil && err != http.ErrServerClosed {
					errc <- fmt.Errorf("doh: %w", err)
				}
			}()
		}
		s.log.Info("listening", "addr", s.cfg.DoHListen, "proto", "doh", "path", s.cfg.DoHPath, "tls", tlsConf != nil)
	}

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errc:
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, d := range dnsSrvs {
		d.ShutdownContext(sctx)
	}
	for _, h := range httpSrvs {
		h.Shutdown(sctx)
	}
	return runErr
}

// ------------------------------------------------------------------ plumbing

// limitedListener caps concurrent connections (slowloris protection).
type limitedListener struct {
	net.Listener
	sem  chan struct{}
	done chan struct{}
	once sync.Once
}

func newLimitedListener(l net.Listener, max int) net.Listener {
	if max <= 0 {
		return l
	}
	return &limitedListener{Listener: l, sem: make(chan struct{}, max), done: make(chan struct{})}
}

func (l *limitedListener) Accept() (net.Conn, error) {
	select {
	case l.sem <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitedConn{Conn: c, release: func() { <-l.sem }}, nil
}

func (l *limitedListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

// certReloader picks up renewed certificates (certbot, ACME clients) without
// a restart by re-checking the file's mtime at most every 30 seconds.
type certReloader struct {
	certFile, keyFile string
	mu                sync.Mutex
	cert              *tls.Certificate
	modTime           time.Time
	checked           time.Time
}

func (c *certReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cert != nil && time.Since(c.checked) < 30*time.Second {
		return c.cert, nil
	}
	c.checked = time.Now()
	fi, err := os.Stat(c.certFile)
	if err != nil {
		if c.cert != nil {
			return c.cert, nil
		}
		return nil, err
	}
	if c.cert == nil || fi.ModTime().After(c.modTime) {
		cert, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
		if err != nil {
			if c.cert != nil {
				return c.cert, nil // keep serving the old one
			}
			return nil, err
		}
		c.cert, c.modTime = &cert, fi.ModTime()
	}
	return c.cert, nil
}
