package main

import (
	"container/list"
	"hash/maphash"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	cacheShards = 64
	staleTTL    = 30 // seconds, RFC 8767 section 4
)

type cacheKey struct {
	name  string // canonical (lower case, fully qualified)
	qtype uint16
	do    bool // DNSSEC records requested: kept apart so non-DO clients never see them
}

type cacheEntry struct {
	key         cacheKey
	msg         *dns.Msg // immutable once stored
	stored      time.Time
	ttl         time.Duration
	hits        uint32
	prefetching bool
}

type cacheShard struct {
	mu  sync.Mutex
	m   map[cacheKey]*list.Element
	lru *list.List
	max int
}

type cacheResult struct {
	Msg      *dns.Msg // nil on miss
	Stale    bool
	Prefetch bool // caller should refresh this entry in the background
}

// Cache is a sharded, size-bounded LRU of complete answers with RFC 2308
// negative caching, RFC 8767 serve-stale and optional prefetching.
type Cache struct {
	shards     [cacheShards]*cacheShard
	seed       maphash.Seed
	minTTL     time.Duration
	maxTTL     time.Duration
	negMaxTTL  time.Duration
	serveStale time.Duration
	prefetch   bool
	failTTL    time.Duration

	failMu sync.Mutex
	fails  map[cacheKey]time.Time
}

func NewCache(cfg *Config) *Cache {
	c := &Cache{
		seed:       maphash.MakeSeed(),
		minTTL:     cfg.MinTTL,
		maxTTL:     cfg.MaxTTL,
		negMaxTTL:  cfg.NegMaxTTL,
		serveStale: cfg.ServeStale,
		prefetch:   cfg.Prefetch,
		failTTL:    cfg.ServfailTTL,
		fails:      make(map[cacheKey]time.Time),
	}
	per := (cfg.CacheSize + cacheShards - 1) / cacheShards
	for i := range c.shards {
		c.shards[i] = &cacheShard{m: make(map[cacheKey]*list.Element), lru: list.New(), max: per}
	}
	return c
}

func (c *Cache) shard(k cacheKey) *cacheShard {
	h := maphash.String(c.seed, k.name) ^ uint64(k.qtype)
	if k.do {
		h ^= 0x9e3779b97f4a7c15
	}
	return c.shards[h%cacheShards]
}

// Get returns a private copy of a cached answer with TTLs counted down.
func (c *Cache) Get(k cacheKey) cacheResult {
	now := time.Now()
	s := c.shard(k)
	s.mu.Lock()
	el, ok := s.m[k]
	if !ok {
		s.mu.Unlock()
		return cacheResult{}
	}
	e := el.Value.(*cacheEntry)
	age := now.Sub(e.stored)

	if age >= e.ttl {
		if c.serveStale <= 0 || age >= e.ttl+c.serveStale {
			s.remove(el)
			s.mu.Unlock()
			return cacheResult{}
		}
		msg := e.msg
		s.mu.Unlock()
		return cacheResult{Msg: withTTL(msg, func(uint32) uint32 { return staleTTL }), Stale: true}
	}

	s.lru.MoveToFront(el)
	e.hits++
	res := cacheResult{}
	remaining := e.ttl - age
	if c.prefetch && !e.prefetching && e.hits >= 2 && e.ttl >= 10*time.Second && remaining < e.ttl/10 {
		e.prefetching = true
		res.Prefetch = true
	}
	msg := e.msg
	s.mu.Unlock()

	elapsed := uint32(age / time.Second)
	res.Msg = withTTL(msg, func(t uint32) uint32 {
		if t > elapsed {
			return t - elapsed
		}
		return 1
	})
	return res
}

// Set stores a private copy of msg. ttl comes from Normalize.
func (c *Cache) Set(k cacheKey, msg *dns.Msg, ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	e := &cacheEntry{key: k, msg: msg.Copy(), stored: time.Now(), ttl: ttl}
	s := c.shard(k)
	s.mu.Lock()
	if old, ok := s.m[k]; ok {
		s.remove(old)
	}
	s.m[k] = s.lru.PushFront(e)
	for s.lru.Len() > s.max {
		s.remove(s.lru.Back())
	}
	s.mu.Unlock()
}

func (s *cacheShard) remove(el *list.Element) {
	delete(s.m, el.Value.(*cacheEntry).key)
	s.lru.Remove(el)
}

// Normalize clamps TTLs in msg (in place) and returns how long it may be
// cached. Positive answers live as long as their shortest record; negative
// answers use min(SOA TTL, SOA MINIMUM) per RFC 2308 section 5.
func (c *Cache) Normalize(msg *dns.Msg) (time.Duration, bool) {
	switch msg.Rcode {
	case dns.RcodeSuccess, dns.RcodeNameError:
	default:
		return 0, false
	}
	if msg.Rcode == dns.RcodeSuccess && len(msg.Answer) > 0 {
		min := uint32(0xFFFFFFFF)
		for _, rr := range msg.Answer {
			h := rr.Header()
			h.Ttl = c.clamp(h.Ttl, c.maxTTL)
			if h.Ttl < min {
				min = h.Ttl
			}
		}
		if min == 0 {
			return 0, false
		}
		return time.Duration(min) * time.Second, true
	}
	// negative answer
	var soa *dns.SOA
	for _, rr := range msg.Ns {
		if s, ok := rr.(*dns.SOA); ok {
			soa = s
			break
		}
	}
	if soa == nil {
		return 0, false // RFC 2308: without an SOA there is nothing to base a lifetime on
	}
	neg := soa.Hdr.Ttl
	if soa.Minttl < neg {
		neg = soa.Minttl
	}
	neg = c.clamp(neg, c.negMaxTTL)
	if neg == 0 {
		return 0, false
	}
	for _, rr := range msg.Ns {
		if h := rr.Header(); h.Ttl > neg {
			h.Ttl = neg
		}
	}
	soa.Hdr.Ttl = neg
	return time.Duration(neg) * time.Second, true
}

func (c *Cache) clamp(ttl uint32, max time.Duration) uint32 {
	if lo := uint32(c.minTTL / time.Second); ttl < lo {
		ttl = lo
	}
	if hi := uint32(max / time.Second); ttl > hi {
		ttl = hi
	}
	return ttl
}

// MarkFailed remembers a resolution failure briefly so a broken zone is not
// hammered (RFC 9520).
func (c *Cache) MarkFailed(k cacheKey) {
	if c.failTTL <= 0 {
		return
	}
	c.failMu.Lock()
	c.fails[k] = time.Now().Add(c.failTTL)
	c.failMu.Unlock()
}

func (c *Cache) RecentlyFailed(k cacheKey) bool {
	c.failMu.Lock()
	defer c.failMu.Unlock()
	until, ok := c.fails[k]
	if !ok {
		return false
	}
	if time.Now().After(until) {
		delete(c.fails, k)
		return false
	}
	return true
}

// Sweep drops entries that are past their stale window.
func (c *Cache) Sweep() {
	now := time.Now()
	for _, s := range c.shards {
		s.mu.Lock()
		for el := s.lru.Back(); el != nil; {
			prev := el.Prev()
			e := el.Value.(*cacheEntry)
			if now.Sub(e.stored) >= e.ttl+c.serveStale {
				s.remove(el)
			}
			el = prev
		}
		s.mu.Unlock()
	}
	c.failMu.Lock()
	for k, until := range c.fails {
		if now.After(until) {
			delete(c.fails, k)
		}
	}
	c.failMu.Unlock()
}

func (c *Cache) Len() int {
	n := 0
	for _, s := range c.shards {
		s.mu.Lock()
		n += s.lru.Len()
		s.mu.Unlock()
	}
	return n
}

func withTTL(m *dns.Msg, f func(uint32) uint32) *dns.Msg {
	out := m.Copy()
	for _, rr := range out.Answer {
		h := rr.Header()
		h.Ttl = f(h.Ttl)
	}
	for _, rr := range out.Ns {
		h := rr.Header()
		h.Ttl = f(h.Ttl)
	}
	return out
}
