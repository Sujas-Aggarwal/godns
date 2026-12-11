package main

import (
	"net/netip"
	"sync"
	"time"
)

const rlShards = 64

type bucket struct {
	tokens float64
	last   time.Time
}

type rlShard struct {
	mu sync.Mutex
	m  map[netip.Addr]*bucket
}

// rateLimiter is a per-client token bucket. IPv6 clients are grouped by /64
// because a single host usually controls a whole /64.
type rateLimiter struct {
	rate, burst float64
	shards      [rlShards]rlShard
}

func newRateLimiter(rate float64, burst int) *rateLimiter {
	if rate <= 0 {
		return nil
	}
	if burst < 1 {
		burst = 1
	}
	l := &rateLimiter{rate: rate, burst: float64(burst)}
	for i := range l.shards {
		l.shards[i].m = make(map[netip.Addr]*bucket)
	}
	return l
}

func rlKey(ip netip.Addr) netip.Addr {
	ip = ip.Unmap()
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	return ip
}

func (l *rateLimiter) Allow(ip netip.Addr) bool {
	if l == nil {
		return true
	}
	k := rlKey(ip)
	b16 := k.As16()
	var h uint
	for _, c := range b16 {
		h = h*31 + uint(c)
	}
	s := &l.shards[h%rlShards]
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.m[k]
	if b == nil {
		b = &bucket{tokens: l.burst, last: now}
		s.m[k] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Sweep removes idle buckets.
func (l *rateLimiter) Sweep() {
	if l == nil {
		return
	}
	cutoff := time.Now().Add(-2 * time.Minute)
	for i := range l.shards {
		s := &l.shards[i]
		s.mu.Lock()
		for k, b := range s.m {
			if b.last.Before(cutoff) {
				delete(s.m, k)
			}
		}
		s.mu.Unlock()
	}
}
