package main

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// fakeInternet runs three authoritative servers on 127.0.0.2-4 sharing one port:
//
//	root (.)  -> delegates com.        to 127.0.0.3
//	com.      -> delegates example.com. to 127.0.0.4 (with glue)
//	example.com. serves the records below.
type fakeInternet struct {
	port    string
	queries atomic.Int32
	servers []*dns.Server
}

func rr(s string) dns.RR {
	r, err := dns.NewRR(s)
	if err != nil {
		panic(err)
	}
	return r
}

func startFakeInternet(t *testing.T) *fakeInternet {
	t.Helper()
	fi := &fakeInternet{}
	soa := rr("example.com. 300 IN SOA ns.example.com. hostmaster.example.com. 1 7200 900 1209600 120")

	handler := func(zone string) dns.HandlerFunc {
		return func(w dns.ResponseWriter, req *dns.Msg) {
			fi.queries.Add(1)
			q := req.Question[0]
			name := dns.CanonicalName(q.Name)
			m := new(dns.Msg)
			m.SetReply(req)
			switch zone {
			case ".":
				m.Ns = []dns.RR{rr("com. 172800 IN NS ns.com.")}
				m.Extra = []dns.RR{rr("ns.com. 172800 IN A 127.0.0.3")}
			case "com.":
				m.Ns = []dns.RR{rr("example.com. 172800 IN NS ns.example.com.")}
				m.Extra = []dns.RR{
					rr("ns.example.com. 172800 IN A 127.0.0.4"),
					rr("www.bank.net. 3600 IN A 6.6.6.6"), // out-of-bailiwick garbage
				}
			case "example.com.":
				m.Authoritative = true
				switch {
				case name == "www.example.com." && q.Qtype == dns.TypeA:
					m.Answer = []dns.RR{rr("www.example.com. 60 IN A 192.0.2.1"), rr("www.example.com. 60 IN A 192.0.2.2")}
					// poison attempt: extra record for a name we are not authoritative for
					m.Answer = append(m.Answer, rr("www.bank.net. 3600 IN A 6.6.6.6"))
					m.Extra = []dns.RR{rr("bank.net. 3600 IN A 6.6.6.6")}
				case name == "alias.example.com." && q.Qtype == dns.TypeA:
					m.Answer = []dns.RR{rr("alias.example.com. 300 IN CNAME www.example.com.")}
				case name == "nodata.example.com." && q.Qtype == dns.TypeAAAA:
					m.Ns = []dns.RR{soa}
				case name == "example.com." && q.Qtype == dns.TypeNS:
					m.Answer = []dns.RR{rr("example.com. 300 IN NS ns.example.com.")}
				case name == "a.b.example.com." && q.Qtype == dns.TypeA:
					m.Answer = []dns.RR{rr("a.b.example.com. 60 IN A 192.0.2.77")}
				case name == "b.example.com." && q.Qtype == dns.TypeNS:
					m.Ns = []dns.RR{soa} // empty non-terminal
				default:
					m.Rcode = dns.RcodeNameError
					m.Ns = []dns.RR{soa}
				}
			}
			w.WriteMsg(m)
		}
	}

	var port string
	for i, z := range []struct{ ip, zone string }{{"127.0.0.2", "."}, {"127.0.0.3", "com."}, {"127.0.0.4", "example.com."}} {
		addr := net.JoinHostPort(z.ip, port)
		if i == 0 {
			addr = "127.0.0.2:0"
		}
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			t.Skipf("cannot bind %s (needs 127/8 loopback): %v", addr, err)
		}
		if i == 0 {
			_, port, _ = net.SplitHostPort(pc.LocalAddr().String())
		}
		srv := &dns.Server{PacketConn: pc, Handler: handler(z.zone)}
		go srv.ActivateAndServe()
		fi.servers = append(fi.servers, srv)
	}
	fi.port = port
	t.Cleanup(func() {
		for _, s := range fi.servers {
			s.Shutdown()
		}
	})
	time.Sleep(50 * time.Millisecond)
	return fi
}

func newTestResolver(t *testing.T, fi *fakeInternet, qmin bool) *Resolver {
	cfg := testCfg()
	cfg.QnameMin = qmin
	res, err := NewResolver(cfg, testLogger(), NewMetrics())
	if err != nil {
		t.Fatal(err)
	}
	res.port = fi.port
	res.root = &delegation{zone: ".", ns: []string{"root."}, glue: map[string][]netip.Addr{"root.": {mustAddr("127.0.0.2")}}}
	return res
}

func resolve(res *Resolver, name string, qt uint16) Result {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return res.Resolve(ctx, name, qt, false)
}

func TestIterativeResolutionAndCaching(t *testing.T) {
	for _, qmin := range []bool{true, false} {
		fi := startFakeInternet(t)
		res := newTestResolver(t, fi, qmin)

		r := resolve(res, "www.example.com.", dns.TypeA)
		if r.Msg.Rcode != dns.RcodeSuccess || len(r.Msg.Answer) != 2 {
			t.Fatalf("qmin=%v: want 2 A records, got rcode=%d %v", qmin, r.Msg.Rcode, r.Msg.Answer)
		}
		for _, a := range r.Msg.Answer {
			if a.Header().Name != "www.example.com." {
				t.Fatalf("poisoned record leaked into answer: %v", a)
			}
		}
		first := fi.queries.Load()
		if first < 3 {
			t.Fatalf("expected root, com and example.com to be queried, got %d queries", first)
		}

		r = resolve(res, "www.example.com.", dns.TypeA)
		if r.Source != "cache" || fi.queries.Load() != first {
			t.Fatalf("second lookup must be a cache hit (source=%s, queries %d->%d)", r.Source, first, fi.queries.Load())
		}

		// a different name in the same zone must reuse the cached delegation
		before := fi.queries.Load()
		r = resolve(res, "a.b.example.com.", dns.TypeA)
		if r.Msg.Rcode != dns.RcodeSuccess || len(r.Msg.Answer) != 1 {
			t.Fatalf("qmin=%v a.b: %+v", qmin, r.Msg)
		}
		if used := fi.queries.Load() - before; qmin && used > 3 || !qmin && used != 1 {
			t.Fatalf("qmin=%v: delegation not reused, %d queries", qmin, used)
		}
	}
}

func TestCNAMEAndNegativeAnswers(t *testing.T) {
	fi := startFakeInternet(t)
	res := newTestResolver(t, fi, true)

	r := resolve(res, "alias.example.com.", dns.TypeA)
	if r.Msg.Rcode != dns.RcodeSuccess || len(r.Msg.Answer) != 3 {
		t.Fatalf("cname chain: %v", r.Msg.Answer)
	}
	if _, ok := r.Msg.Answer[0].(*dns.CNAME); !ok {
		t.Fatalf("CNAME must come first: %v", r.Msg.Answer)
	}

	r = resolve(res, "nope.example.com.", dns.TypeA)
	if r.Msg.Rcode != dns.RcodeNameError || !hasSOA(r.Msg.Ns) {
		t.Fatalf("want NXDOMAIN+SOA, got %+v", r.Msg)
	}
	q := fi.queries.Load()
	r = resolve(res, "nope.example.com.", dns.TypeA)
	if r.Source != "cache" || fi.queries.Load() != q {
		t.Fatal("NXDOMAIN must be cached")
	}
	if ttl := r.Msg.Ns[0].Header().Ttl; ttl > 120 {
		t.Fatalf("negative TTL must be min(SOA ttl, minimum)=120, got %d", ttl)
	}

	r = resolve(res, "nodata.example.com.", dns.TypeAAAA)
	if r.Msg.Rcode != dns.RcodeSuccess || len(r.Msg.Answer) != 0 || !hasSOA(r.Msg.Ns) {
		t.Fatalf("want NODATA, got %+v", r.Msg)
	}
}

func TestQnameMinimisationEmptyNonTerminal(t *testing.T) {
	fi := startFakeInternet(t)
	res := newTestResolver(t, fi, true)
	// b.example.com. returns NODATA for NS (empty non-terminal) - must keep going
	r := resolve(res, "a.b.example.com.", dns.TypeA)
	if len(r.Msg.Answer) != 1 {
		t.Fatalf("got %+v", r.Msg)
	}
}

func TestServeStaleWhenUpstreamDies(t *testing.T) {
	fi := startFakeInternet(t)
	res := newTestResolver(t, fi, false)
	if r := resolve(res, "www.example.com.", dns.TypeA); len(r.Msg.Answer) != 2 {
		t.Fatal("setup failed")
	}
	// expire the entry, then kill the upstream world
	k := cacheKey{"www.example.com.", dns.TypeA, false}
	s := res.cache.shard(k)
	s.mu.Lock()
	s.m[k].Value.(*cacheEntry).stored = time.Now().Add(-10 * time.Minute)
	s.mu.Unlock()
	for _, srv := range fi.servers {
		srv.Shutdown()
	}
	res.deleg.drop("example.com.")
	res.deleg.drop("com.")
	r := resolve(res, "www.example.com.", dns.TypeA)
	if r.Source != "stale" || len(r.Msg.Answer) != 2 || r.EDE != edeStale {
		t.Fatalf("want stale answer, got source=%s ede=%d msg=%v", r.Source, r.EDE, r.Msg)
	}
}

func TestScrubDropsOutOfBailiwick(t *testing.T) {
	resp := new(dns.Msg)
	resp.Answer = []dns.RR{rr("www.example.com. 60 IN A 192.0.2.1"), rr("evil.org. 60 IN A 6.6.6.6"), rr("www.example.com. 60 IN TXT \"x\"")}
	resp.Ns = []dns.RR{rr("org. 60 IN NS ns.evil.org.")}
	resp.Extra = []dns.RR{rr("ns.evil.org. 60 IN A 6.6.6.6")}
	sc := scrub(resp, "example.com.", "www.example.com.", dns.TypeA, false)
	if len(sc.answer) != 1 || len(sc.authority) != 0 || len(sc.glue) != 0 {
		t.Fatalf("scrub kept too much: %+v", sc)
	}
}

func TestPrivateUpstreamBlocked(t *testing.T) {
	cfg := testCfg()
	cfg.AllowPrivateNS = false
	res, _ := NewResolver(cfg, testLogger(), NewMetrics())
	for _, s := range []string{"127.0.0.1", "10.1.2.3", "192.168.0.1", "169.254.1.1", "100.64.0.1", "0.0.0.0"} {
		if res.usable(mustAddr(s)) {
			t.Fatalf("%s must not be a usable upstream", s)
		}
	}
	if !res.usable(mustAddr("198.41.0.4")) {
		t.Fatal("public v4 must be usable")
	}
	if res.usable(mustAddr("2001:503:ba3e::2:30")) {
		t.Fatal("v6 is off by default")
	}
}
