package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, p, _ := net.SplitHostPort(l.Addr().String())
	return p
}

func startFrontEnd(t *testing.T, allow string) (addr string, res *Resolver, srv *Server) {
	fi := startFakeInternet(t)
	res = newTestResolver(t, fi, true)
	res.cfg.Allow = []netip.Prefix{netip.MustParsePrefix(allow)}
	res.cfg.RateLimit = 0
	port := freePort(t)
	addr = "127.0.0.1:" + port
	res.cfg.Listen = []string{addr}
	res.cfg.MaxTCP = 10
	srv = NewServer(res.cfg, testLogger(), res, res.met)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	time.Sleep(100 * time.Millisecond)
	return
}

func ask(t *testing.T, netw, addr, name string, qt uint16, mod func(*dns.Msg)) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(name, qt)
	m.RecursionDesired = true
	if mod != nil {
		mod(m)
	}
	c := &dns.Client{Net: netw, Timeout: 3 * time.Second}
	r, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("%s %s: %v", netw, name, err)
	}
	return r
}

func TestFrontEndUDPTCP(t *testing.T) {
	addr, _, _ := startFrontEnd(t, "127.0.0.0/8")

	for _, n := range []string{"udp", "tcp"} {
		r := ask(t, n, addr, "www.example.com.", dns.TypeA, nil)
		if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 2 || !r.RecursionAvailable || r.AuthenticatedData {
			t.Fatalf("%s: bad reply %v", n, r)
		}
	}
	// the client's case is echoed
	r := ask(t, "udp", addr, "WwW.ExAmPlE.cOm.", dns.TypeA, nil)
	if r.Question[0].Name != "WwW.ExAmPlE.cOm." || r.Answer[0].Header().Name != "WwW.ExAmPlE.cOm." {
		t.Fatalf("case not preserved: %v", r)
	}
	// RD=0 is refused (no cache snooping)
	r = ask(t, "udp", addr, "www.example.com.", dns.TypeA, func(m *dns.Msg) { m.RecursionDesired = false })
	if r.Rcode != dns.RcodeRefused {
		t.Fatalf("RD=0 must be refused, got %s", dns.RcodeToString[r.Rcode])
	}
	// ANY is answered minimally (RFC 8482)
	r = ask(t, "udp", addr, "example.com.", dns.TypeANY, nil)
	if len(r.Answer) != 1 || r.Answer[0].Header().Rrtype != dns.TypeHINFO {
		t.Fatalf("ANY: %v", r)
	}
	// AXFR refused
	r = ask(t, "tcp", addr, "example.com.", dns.TypeAXFR, nil)
	if r.Rcode != dns.RcodeRefused {
		t.Fatalf("AXFR must be refused")
	}
	// EDNS version 1 -> BADVERS
	r = ask(t, "udp", addr, "www.example.com.", dns.TypeA, func(m *dns.Msg) {
		m.SetEdns0(1232, false)
		m.IsEdns0().SetVersion(1)
	})
	if r.Rcode != dns.RcodeBadVers {
		t.Fatalf("want BADVERS, got %s", dns.RcodeToString[r.Rcode])
	}
	// EDNS is echoed when sent
	r = ask(t, "udp", addr, "www.example.com.", dns.TypeA, func(m *dns.Msg) { m.SetEdns0(4096, true) })
	if r.IsEdns0() == nil {
		t.Fatal("OPT missing in reply")
	}
	// NXDOMAIN passes through
	r = ask(t, "udp", addr, "missing.example.com.", dns.TypeA, nil)
	if r.Rcode != dns.RcodeNameError {
		t.Fatalf("want NXDOMAIN, got %s", dns.RcodeToString[r.Rcode])
	}
}

func TestFrontEndACL(t *testing.T) {
	addr, _, _ := startFrontEnd(t, "203.0.113.0/24") // loopback not allowed
	r := ask(t, "udp", addr, "www.example.com.", dns.TypeA, nil)
	if r.Rcode != dns.RcodeRefused || len(r.Answer) != 0 {
		t.Fatalf("client outside ACL must be refused, got %v", r)
	}
}

func TestUDPTruncation(t *testing.T) {
	fi := startFakeInternet(t)
	res := newTestResolver(t, fi, false)
	s := NewServer(res.cfg, testLogger(), res, res.met)
	big := new(dns.Msg)
	req := new(dns.Msg)
	req.SetQuestion("big.example.com.", dns.TypeTXT)
	big.SetReply(req)
	for i := 0; i < 40; i++ {
		big.Answer = append(big.Answer, rr(`big.example.com. 60 IN TXT "`+string(bytes.Repeat([]byte{'x'}, 100))+`"`))
	}
	big.Truncate(s.udpLimit(req))
	if !big.Truncated || big.Len() > 512 {
		t.Fatalf("must truncate to 512 without EDNS (len=%d tc=%v)", big.Len(), big.Truncated)
	}
}

func TestDoH(t *testing.T) {
	fi := startFakeInternet(t)
	res := newTestResolver(t, fi, true)
	res.cfg.Allow = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	s := NewServer(res.cfg, testLogger(), res, res.met)
	ts := httptest.NewServer(http.HandlerFunc(s.dohHandler))
	defer ts.Close()

	q := new(dns.Msg)
	q.SetQuestion("www.example.com.", dns.TypeA)
	wire, _ := q.Pack()

	resp, err := http.Get(ts.URL + "?dns=" + base64.RawURLEncoding.EncodeToString(wire))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	out := new(dns.Msg)
	if err := out.Unpack(body); err != nil || len(out.Answer) != 2 {
		t.Fatalf("GET: %v %v", err, out)
	}
	if resp.Header.Get("Content-Type") != "application/dns-message" || resp.Header.Get("Cache-Control") == "" {
		t.Fatalf("headers: %v", resp.Header)
	}

	resp, err = http.Post(ts.URL, "application/dns-message", bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("POST status %d", resp.StatusCode)
	}
	resp, _ = http.Post(ts.URL, "text/plain", bytes.NewReader(wire))
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("want 415, got %d", resp.StatusCode)
	}
}

func TestRotateRRsets(t *testing.T) {
	mk := func() []dns.RR {
		return []dns.RR{rr("a.example. 60 IN A 192.0.2.1"), rr("a.example. 60 IN A 192.0.2.2"), rr("a.example. 60 IN A 192.0.2.3")}
	}
	a := mk()
	rotateRRsets(a, 1)
	if a[0].(*dns.A).A.String() != "192.0.2.2" || len(a) != 3 {
		t.Fatalf("rotation wrong: %v", a)
	}
}
