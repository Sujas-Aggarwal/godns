package main

import (
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func testCfg() *Config {
	return &Config{
		CacheSize: 64000, MaxTTL: 24 * time.Hour, NegMaxTTL: time.Hour,
		ServeStale: time.Hour, ServfailTTL: time.Second, Prefetch: true,
		RequestTimeout: 3 * time.Second, UpstreamTimeout: 500 * time.Millisecond,
		MaxUpstream: 64, UDPSize: 1232, QnameMin: true, AllowPrivateNS: true,
	}
}

func aMsg(name, ip string, ttl uint32) *dns.Msg {
	m := new(dns.Msg)
	rr, _ := dns.NewRR(name + " " + itoa(ttl) + " IN A " + ip)
	m.Answer = []dns.RR{rr}
	return m
}

func itoa(n uint32) string { return strconv.FormatUint(uint64(n), 10) }

func TestCacheTTLCountdownAndExpiry(t *testing.T) {
	c := NewCache(testCfg())
	k := cacheKey{"example.com.", dns.TypeA, false}
	msg := aMsg("example.com.", "192.0.2.1", 100)
	ttl, ok := c.Normalize(msg)
	if !ok || ttl != 100*time.Second {
		t.Fatalf("normalize: %v %v", ttl, ok)
	}
	c.Set(k, msg, ttl)
	res := c.Get(k)
	if res.Msg == nil || res.Stale || res.Msg.Answer[0].Header().Ttl > 100 {
		t.Fatalf("bad hit: %+v", res)
	}
	// age the entry by hand
	s := c.shard(k)
	s.mu.Lock()
	s.m[k].Value.(*cacheEntry).stored = time.Now().Add(-40 * time.Second)
	s.mu.Unlock()
	if got := c.Get(k).Msg.Answer[0].Header().Ttl; got > 60 || got < 58 {
		t.Fatalf("ttl after 40s = %d", got)
	}
	s.mu.Lock()
	s.m[k].Value.(*cacheEntry).stored = time.Now().Add(-200 * time.Second)
	s.mu.Unlock()
	res = c.Get(k)
	if !res.Stale || res.Msg.Answer[0].Header().Ttl != staleTTL {
		t.Fatalf("expected stale with ttl %d, got %+v", staleTTL, res)
	}
	s.mu.Lock()
	s.m[k].Value.(*cacheEntry).stored = time.Now().Add(-3 * time.Hour)
	s.mu.Unlock()
	if c.Get(k).Msg != nil {
		t.Fatal("entry beyond stale window must be gone")
	}
}

func TestNegativeTTLUsesSOAMinimum(t *testing.T) {
	c := NewCache(testCfg())
	soa, _ := dns.NewRR("example.com. 3600 IN SOA ns.example.com. h.example.com. 1 2 3 4 60")
	m := &dns.Msg{}
	m.Rcode = dns.RcodeNameError
	m.Ns = []dns.RR{soa}
	ttl, ok := c.Normalize(m)
	if !ok || ttl != 60*time.Second {
		t.Fatalf("want 60s, got %v %v", ttl, ok)
	}
	if m.Ns[0].Header().Ttl != 60 {
		t.Fatal("SOA ttl must be rewritten to the negative ttl")
	}
	m2 := &dns.Msg{}
	m2.Rcode = dns.RcodeNameError
	if _, ok := c.Normalize(m2); ok {
		t.Fatal("negative answer without SOA must not be cached")
	}
}

func TestCacheLRUEviction(t *testing.T) {
	cfg := testCfg()
	cfg.CacheSize = 1000
	c := NewCache(cfg)
	for i := 0; i < 5000; i++ {
		k := cacheKey{dns.Fqdn("h" + time.Duration(i).String() + ".example."), dns.TypeA, false}
		c.Set(k, aMsg(k.name, "192.0.2.1", 60), time.Minute)
	}
	if n := c.Len(); n > 1000+cacheShards {
		t.Fatalf("cache grew to %d", n)
	}
}

func TestRateLimiter(t *testing.T) {
	l := newRateLimiter(1, 3)
	ip := mustAddr("192.0.2.9")
	for i := 0; i < 3; i++ {
		if !l.Allow(ip) {
			t.Fatalf("burst call %d denied", i)
		}
	}
	if l.Allow(ip) {
		t.Fatal("4th call must be limited")
	}
	if !l.Allow(mustAddr("192.0.2.10")) {
		t.Fatal("other clients unaffected")
	}
}
