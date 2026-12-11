package main

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// ---------------------------------------------------------------- delegations

// delegCache remembers zone cuts so resolution rarely starts at the root.
type delegCache struct {
	mu  sync.RWMutex
	m   map[string]*delegation
	max int
}

func newDelegCache(max int) *delegCache {
	return &delegCache{m: make(map[string]*delegation), max: max}
}

// closest returns the deepest cached delegation enclosing qname, or root.
// For DS queries the zone's own delegation is skipped: DS lives in the parent.
func (d *delegCache) closest(qname string, skipSelf bool, root *delegation) *delegation {
	labels := dns.SplitDomainName(qname)
	start := 0
	if skipSelf && len(labels) > 0 {
		start = 1
	}
	now := time.Now()
	d.mu.RLock()
	defer d.mu.RUnlock()
	for i := start; i < len(labels); i++ {
		zone := strings.Join(labels[i:], ".") + "."
		if dl, ok := d.m[zone]; ok && now.Before(dl.expires) {
			return dl
		}
	}
	return root
}

func (d *delegCache) put(dl *delegation) {
	d.mu.Lock()
	if len(d.m) >= d.max {
		now := time.Now()
		n := 0
		for k, v := range d.m {
			if now.After(v.expires) || n < d.max/10 {
				delete(d.m, k)
				n++
			}
		}
	}
	d.m[dl.zone] = dl
	d.mu.Unlock()
}

func (d *delegCache) drop(zone string) {
	d.mu.Lock()
	delete(d.m, zone)
	d.mu.Unlock()
}

func (d *delegCache) Len() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.m)
}

// --------------------------------------------------------------- server stats

type serverStat struct {
	srtt      time.Duration
	fails     int
	downUntil time.Time
	seen      time.Time
}

// infraCache tracks authoritative server health and latency (smoothed RTT,
// exponential backoff on failure) so the fastest working server is tried first.
type infraCache struct {
	mu sync.Mutex
	m  map[netip.Addr]*serverStat
}

func newInfraCache() *infraCache { return &infraCache{m: make(map[netip.Addr]*serverStat)} }

func (ic *infraCache) order(addrs []netip.Addr) []netip.Addr {
	type scored struct {
		a netip.Addr
		s float64
	}
	seen := make(map[netip.Addr]bool, len(addrs))
	list := make([]scored, 0, len(addrs))
	now := time.Now()
	ic.mu.Lock()
	for _, a := range addrs {
		if seen[a] {
			continue
		}
		seen[a] = true
		var s float64
		if st := ic.m[a]; st == nil {
			s = float64(rand.IntN(40)) // unknown: probe early so we learn its speed
		} else {
			s = float64(st.srtt.Milliseconds()) + float64(rand.IntN(10))
			if now.Before(st.downUntil) {
				s += 10000
			}
		}
		list = append(list, scored{a, s})
	}
	ic.mu.Unlock()
	sort.Slice(list, func(i, j int) bool { return list[i].s < list[j].s })
	out := make([]netip.Addr, len(list))
	for i, x := range list {
		out[i] = x.a
	}
	return out
}

func (ic *infraCache) success(a netip.Addr, rtt time.Duration) {
	ic.mu.Lock()
	defer ic.mu.Unlock()
	st := ic.m[a]
	if st == nil {
		if len(ic.m) > 50000 {
			ic.evictLocked()
		}
		st = &serverStat{srtt: rtt}
		ic.m[a] = st
	} else {
		st.srtt = (st.srtt*7 + rtt*3) / 10
	}
	st.fails = 0
	st.downUntil = time.Time{}
	st.seen = time.Now()
}

func (ic *infraCache) fail(a netip.Addr) {
	ic.mu.Lock()
	defer ic.mu.Unlock()
	st := ic.m[a]
	if st == nil {
		if len(ic.m) > 50000 {
			ic.evictLocked()
		}
		st = &serverStat{srtt: time.Second}
		ic.m[a] = st
	}
	st.fails++
	shift := st.fails
	if shift > 7 {
		shift = 7
	}
	st.downUntil = time.Now().Add(time.Duration(1<<shift) * time.Second / 2) // 1s .. ~64s
	st.seen = time.Now()
}

func (ic *infraCache) evictLocked() {
	cutoff := time.Now().Add(-time.Hour)
	for k, v := range ic.m {
		if v.seen.Before(cutoff) {
			delete(ic.m, k)
		}
	}
	for k := range ic.m {
		if len(ic.m) <= 40000 {
			break
		}
		delete(ic.m, k)
	}
}

// ----------------------------------------------------------------- singleflight

type flightCall struct {
	done chan struct{}
	msg  *dns.Msg
	err  error
}

// flightGroup collapses concurrent identical resolutions into one.
type flightGroup struct {
	mu sync.Mutex
	m  map[string]*flightCall
}

// Do runs fn once per key at a time. The returned message is shared between
// callers and must be copied before it is modified.
func (g *flightGroup) Do(ctx context.Context, key string, fn func() (*dns.Msg, error)) (*dns.Msg, error, bool) {
	g.mu.Lock()
	if g.m == nil {
		g.m = make(map[string]*flightCall)
	}
	if c, ok := g.m[key]; ok {
		g.mu.Unlock()
		select {
		case <-c.done:
			return c.msg, c.err, true
		case <-ctx.Done():
			return nil, ctx.Err(), true
		}
	}
	c := &flightCall{done: make(chan struct{})}
	g.m[key] = c
	g.mu.Unlock()

	c.msg, c.err = fn()

	g.mu.Lock()
	delete(g.m, key)
	g.mu.Unlock()
	close(c.done)
	return c.msg, c.err, false
}
