package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const (
	maxWalkSteps      = 32 // referrals + minimisation steps for one name
	maxCNAMEs         = 10 // alias hops for one client query
	maxRecursion      = 6  // nested lookups (NS addresses, CNAME targets)
	maxServersPerStep = 6  // servers tried for one question
	maxNSLookups      = 4  // NS names resolved per delegation (NRDelegation attack limit)
	maxMinimized      = 10 // minimised queries before sending the full name
	upstreamUDPSize   = 1232
)

// RFC 8914 extended error codes we attach.
const (
	edeStale                = 3
	edeNoReachableAuthority = 22
)

var (
	errBudget    = errors.New("upstream query budget exhausted")
	errLoop      = errors.New("resolution loop")
	errDepth     = errors.New("recursion too deep")
	errNoServers = errors.New("no reachable authoritative servers")
	errTooLong   = errors.New("too many referrals")
	privateCGNAT = netip.MustParsePrefix("100.64.0.0/10")
)

type resultKind int

const (
	kindAnswer resultKind = iota + 1
	kindNoData
	kindNXDomain
	kindReferral
)

type upstreamResult struct {
	kind      resultKind
	rcode     int
	answer    []dns.RR
	authority []dns.RR
	deleg     *delegation
}

// reqState carries the limits for one client query across nested lookups.
type reqState struct {
	budget     int
	cnames     int
	inProgress map[cacheKey]struct{}
}

// Result is what Resolve hands to the server layer.
type Result struct {
	Msg    *dns.Msg
	Source string // cache, upstream, stale, failure
	EDE    uint16
}

// Resolver is a full iterative resolver: it starts at the root hints and
// follows referrals itself rather than forwarding to another resolver.
type Resolver struct {
	cfg    *Config
	log    *slog.Logger
	met    *Metrics
	cache  *Cache
	deleg  *delegCache
	infra  *infraCache
	flight flightGroup
	root   *delegation
	port   string
	udp    *dns.Client
	tcp    *dns.Client
}

func NewResolver(cfg *Config, log *slog.Logger, met *Metrics) (*Resolver, error) {
	root := builtinRootDelegation()
	if cfg.RootHintsFile != "" {
		var err error
		if root, err = loadRootHints(cfg.RootHintsFile); err != nil {
			return nil, err
		}
	}
	return &Resolver{
		cfg:   cfg,
		log:   log,
		met:   met,
		cache: NewCache(cfg),
		deleg: newDelegCache(50000),
		infra: newInfraCache(),
		root:  root,
		port:  "53",
		udp:   &dns.Client{Net: "udp", Timeout: cfg.UpstreamTimeout},
		tcp:   &dns.Client{Net: "tcp", Timeout: cfg.UpstreamTimeout},
	}, nil
}

func flightKey(k cacheKey) string {
	s := k.name + "|" + strconv.Itoa(int(k.qtype))
	if k.do {
		s += "|do"
	}
	return s
}

// Resolve answers one question: cache first, then full iterative resolution.
// It never returns a nil message.
func (r *Resolver) Resolve(ctx context.Context, name string, qtype uint16, do bool) Result {
	key := cacheKey{dns.CanonicalName(name), qtype, do}

	cached := r.cache.Get(key)
	if cached.Msg != nil && !cached.Stale {
		r.met.Inc("resolvd_cache_total", "result", "hit")
		if cached.Prefetch {
			go r.refresh(key)
		}
		return Result{Msg: cached.Msg, Source: "cache"}
	}
	if r.cache.RecentlyFailed(key) {
		return r.failure(cached, errNoServers)
	}
	r.met.Inc("resolvd_cache_total", "result", "miss")

	msg, err, shared := r.flight.Do(ctx, flightKey(key), func() (*dns.Msg, error) { return r.resolveFresh(key) })
	if err != nil || msg == nil {
		if !shared {
			r.cache.MarkFailed(key)
		}
		r.log.Debug("resolution failed", "name", key.name, "type", dns.TypeToString[qtype], "err", err)
		return r.failure(cached, err)
	}
	return Result{Msg: msg.Copy(), Source: "upstream"}
}

func (r *Resolver) failure(stale cacheResult, err error) Result {
	if stale.Msg != nil {
		r.met.Inc("resolvd_cache_total", "result", "stale")
		return Result{Msg: stale.Msg, Source: "stale", EDE: edeStale}
	}
	m := new(dns.Msg)
	m.Rcode = dns.RcodeServerFailure
	res := Result{Msg: m, Source: "failure"}
	if errors.Is(err, errNoServers) || errors.Is(err, context.DeadlineExceeded) {
		res.EDE = edeNoReachableAuthority
	}
	return res
}

func (r *Resolver) refresh(key cacheKey) {
	r.met.Inc("resolvd_prefetch_total")
	r.flight.Do(context.Background(), flightKey(key), func() (*dns.Msg, error) { return r.resolveFresh(key) })
}

func (r *Resolver) resolveFresh(key cacheKey) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(context.Background(), r.cfg.RequestTimeout)
	defer cancel()
	st := &reqState{budget: r.cfg.MaxUpstream, inProgress: map[cacheKey]struct{}{}}
	return r.lookup(ctx, st, key.name, key.qtype, key.do, 0)
}

// lookup resolves name/qtype, using and filling the cache. Nested calls
// (depth > 0) may be answered straight from the cache.
func (r *Resolver) lookup(ctx context.Context, st *reqState, name string, qtype uint16, do bool, depth int) (*dns.Msg, error) {
	key := cacheKey{dns.CanonicalName(name), qtype, do}
	if depth > 0 {
		if c := r.cache.Get(key); c.Msg != nil && !c.Stale {
			return c.Msg, nil
		}
	}
	if depth > maxRecursion {
		return nil, errDepth
	}
	if _, busy := st.inProgress[key]; busy {
		return nil, errLoop
	}
	st.inProgress[key] = struct{}{}
	defer delete(st.inProgress, key)

	msg, err := r.iterate(ctx, st, key.name, qtype, do, depth)
	if err != nil {
		return nil, err
	}
	if ttl, ok := r.cache.Normalize(msg); ok {
		r.cache.Set(key, msg, ttl)
	}
	return msg, nil
}

// iterate resolves one name and chases CNAMEs that leave the zone.
func (r *Resolver) iterate(ctx context.Context, st *reqState, name string, qtype uint16, do bool, depth int) (*dns.Msg, error) {
	res, err := r.walk(ctx, st, name, qtype, do, depth)
	if err != nil {
		return nil, err
	}
	out := buildMsg(res)
	if out.Rcode != dns.RcodeSuccess || qtype == dns.TypeCNAME {
		return out, nil
	}
	tail, hasData := chainTail(out.Answer, name, qtype)
	if hasData || tail == name || hasSOA(out.Ns) {
		return out, nil
	}
	// The answer ends in a CNAME whose target lives elsewhere: resolve it.
	if st.cnames++; st.cnames > maxCNAMEs {
		return nil, errLoop
	}
	sub, err := r.lookup(ctx, st, tail, qtype, do, depth+1)
	if err != nil {
		return nil, err
	}
	merged := new(dns.Msg)
	merged.Rcode = sub.Rcode
	merged.Answer = append(out.Answer, sub.Answer...)
	merged.Ns = sub.Ns
	return merged, nil
}

// walk performs the iterative descent from the closest known delegation.
func (r *Resolver) walk(ctx context.Context, st *reqState, qname string, qtype uint16, do bool, depth int) (*upstreamResult, error) {
	fullLabels := dns.CountLabel(qname)
	del := r.deleg.closest(qname, qtype == dns.TypeDS, r.root)
	curLabels := dns.CountLabel(del.zone) + 1
	minimize := r.cfg.QnameMin
	minimized, restarts := 0, 0

	for step := 0; step < maxWalkSteps; step++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		sendName, sendType, isMin := qname, qtype, false
		if minimize && curLabels < fullLabels && minimized < maxMinimized {
			sendName, sendType, isMin = lastLabels(qname, curLabels), dns.TypeNS, true
		}

		res, err := r.queryZone(ctx, st, del, sendName, sendType, do, depth)
		if err != nil {
			if isMin && !errors.Is(err, errBudget) && ctx.Err() == nil {
				minimize = false // some servers choke on minimised names; retry in full
				continue
			}
			if del.zone != "." && restarts < 2 && !errors.Is(err, errBudget) && ctx.Err() == nil {
				// The cached delegation may be stale; forget it and go up a level.
				restarts++
				r.deleg.drop(del.zone)
				del = r.deleg.closest(qname, qtype == dns.TypeDS, r.root)
				curLabels = dns.CountLabel(del.zone) + 1
				continue
			}
			return nil, err
		}

		switch res.kind {
		case kindReferral:
			del = res.deleg
			r.deleg.put(del)
			curLabels = dns.CountLabel(del.zone) + 1
		case kindAnswer:
			if !isMin {
				return res, nil
			}
			if hasRRType(res.answer, dns.TypeCNAME) {
				minimize = false // alias in the middle of the path: ask for the real name
			} else {
				curLabels++
				minimized++
			}
		case kindNoData:
			if !isMin {
				return res, nil
			}
			curLabels++
			minimized++
		case kindNXDomain:
			if !isMin {
				return res, nil
			}
			minimize = false // relaxed mode: some servers wrongly NXDOMAIN empty non-terminals
		}
	}
	return nil, errTooLong
}

// queryZone asks the servers of one delegation until one gives a usable reply.
func (r *Resolver) queryZone(ctx context.Context, st *reqState, del *delegation, sendName string, sendType uint16, do bool, depth int) (*upstreamResult, error) {
	tried := map[netip.Addr]bool{}
	try := func(addrs []netip.Addr) (*upstreamResult, error) {
		for _, a := range r.infra.order(addrs) {
			if tried[a] {
				continue
			}
			if len(tried) >= maxServersPerStep {
				break
			}
			tried[a] = true
			if st.budget <= 0 {
				return nil, errBudget
			}
			st.budget--
			resp, rtt, err := r.exchange(ctx, a, sendName, sendType, do)
			if err != nil {
				r.infra.fail(a)
				if cerr := ctx.Err(); cerr != nil {
					return nil, cerr
				}
				continue
			}
			res := r.classify(resp, del, sendName, sendType, do)
			if res == nil {
				r.infra.fail(a) // lame, refused or SERVFAIL
				r.met.Inc("resolvd_upstream_lame_total")
				continue
			}
			r.infra.success(a, rtt)
			return res, nil
		}
		return nil, nil
	}

	if res, err := try(r.knownAddrs(del)); res != nil || err != nil {
		return res, err
	}
	// No (working) address known: resolve some of the NS names ourselves.
	if depth < maxRecursion {
		looked := 0
		for _, ns := range del.ns {
			if looked >= maxNSLookups {
				break
			}
			if _, ok := del.glue[ns]; ok {
				continue
			}
			looked++
			if res, err := try(r.resolveNSAddrs(ctx, st, ns, depth)); res != nil || err != nil {
				return res, err
			}
		}
	}
	return nil, errNoServers
}

func (r *Resolver) usable(a netip.Addr) bool {
	if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() {
		return false
	}
	if a.Is6() && !r.cfg.UpstreamIPv6 {
		return false
	}
	if !r.cfg.AllowPrivateNS && (a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || privateCGNAT.Contains(a)) {
		return false // stops hostile zones from pointing us at internal hosts
	}
	return true
}

// knownAddrs lists addresses for a delegation from glue and the cache.
func (r *Resolver) knownAddrs(del *delegation) []netip.Addr {
	var out []netip.Addr
	for _, ns := range del.ns {
		if g, ok := del.glue[ns]; ok {
			out = append(out, g...)
			continue
		}
		for _, t := range r.addrTypes() {
			if c := r.cache.Get(cacheKey{ns, t, false}); c.Msg != nil && !c.Stale {
				out = append(out, addrsFromRRs(c.Msg.Answer)...)
			}
		}
	}
	return r.filterUsable(out)
}

func (r *Resolver) addrTypes() []uint16 {
	if r.cfg.UpstreamIPv6 {
		return []uint16{dns.TypeA, dns.TypeAAAA}
	}
	return []uint16{dns.TypeA}
}

func (r *Resolver) filterUsable(in []netip.Addr) []netip.Addr {
	out := in[:0:0]
	for _, a := range in {
		if r.usable(a) {
			out = append(out, a)
		}
	}
	return out
}

func (r *Resolver) resolveNSAddrs(ctx context.Context, st *reqState, ns string, depth int) []netip.Addr {
	var out []netip.Addr
	for _, t := range r.addrTypes() {
		msg, err := r.lookup(ctx, st, ns, t, false, depth+1)
		if err != nil {
			continue
		}
		out = append(out, addrsFromRRs(msg.Answer)...)
	}
	return r.filterUsable(out)
}

// exchange sends one query to one server, retrying over TCP on truncation
// and without EDNS if the server rejects it.
func (r *Resolver) exchange(ctx context.Context, addr netip.Addr, name string, qtype uint16, do bool) (*dns.Msg, time.Duration, error) {
	hostport := net.JoinHostPort(addr.String(), r.port)
	qname := name
	if r.cfg.Use0x20 {
		qname = randomCase(name)
	}
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		m := new(dns.Msg)
		m.SetQuestion(qname, qtype)
		m.Id = randomID()
		m.RecursionDesired = false
		if attempt == 0 {
			m.SetEdns0(upstreamUDPSize, do)
		}

		r.met.Inc("resolvd_upstream_queries_total", "transport", "udp")
		resp, rtt, err := r.udp.ExchangeContext(ctx, m, hostport)
		if err == nil && resp.Truncated {
			r.met.Inc("resolvd_upstream_queries_total", "transport", "tcp")
			var rtt2 time.Duration
			resp, rtt2, err = r.tcp.ExchangeContext(ctx, m, hostport)
			rtt += rtt2
		}
		if err != nil {
			r.met.Inc("resolvd_upstream_errors_total")
			return nil, 0, err
		}
		if resp.Rcode == dns.RcodeFormatError && attempt == 0 && resp.IsEdns0() == nil {
			lastErr = errors.New("server rejected EDNS")
			continue
		}
		if err := validateResponse(m, resp, r.cfg.Use0x20); err != nil {
			r.met.Inc("resolvd_upstream_errors_total")
			return nil, 0, err
		}
		return resp, rtt, nil
	}
	return nil, 0, lastErr
}

func validateResponse(q, resp *dns.Msg, exactCase bool) error {
	if !resp.Response || resp.Id != q.Id || len(resp.Question) != 1 {
		return errors.New("mismatched response")
	}
	a, b := q.Question[0], resp.Question[0]
	if a.Qtype != b.Qtype || a.Qclass != b.Qclass {
		return errors.New("mismatched question")
	}
	if exactCase {
		if a.Name != b.Name {
			return errors.New("0x20 case mismatch")
		}
	} else if !strings.EqualFold(a.Name, b.Name) {
		return errors.New("mismatched question name")
	}
	return nil
}

// classify turns a raw upstream reply into a scrubbed, typed result.
// It returns nil for lame, refused or otherwise unusable replies.
func (r *Resolver) classify(resp *dns.Msg, del *delegation, sendName string, sendType uint16, do bool) *upstreamResult {
	if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
		return nil
	}
	sc := scrub(resp, del.zone, sendName, sendType, do)
	res := &upstreamResult{rcode: resp.Rcode, answer: sc.answer, authority: sc.authority}
	soa := hasSOA(sc.authority)

	if resp.Rcode == dns.RcodeNameError {
		if !resp.Authoritative && !soa {
			return nil
		}
		res.kind = kindNXDomain
		return res
	}
	if len(sc.answer) > 0 {
		res.kind = kindAnswer
		return res
	}
	if !soa {
		if d := r.referral(sc, del); d != nil {
			res.kind, res.deleg = kindReferral, d
			return res
		}
	}
	if soa || resp.Authoritative {
		res.kind = kindNoData
		return res
	}
	return nil
}

func (r *Resolver) referral(sc scrubbed, del *delegation) *delegation {
	var zone string
	var ns []string
	lowest := uint32(0xFFFFFFFF)
	for _, rr := range sc.authority {
		v, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		owner := dns.CanonicalName(v.Hdr.Name)
		if zone == "" {
			zone = owner
		}
		if owner != zone {
			continue
		}
		ns = append(ns, dns.CanonicalName(v.Ns))
		if v.Hdr.Ttl < lowest {
			lowest = v.Hdr.Ttl
		}
	}
	if zone == "" || dns.CountLabel(zone) <= dns.CountLabel(del.zone) {
		return nil // not a step downwards
	}
	ttl := time.Duration(lowest) * time.Second
	if ttl < 30*time.Second {
		ttl = 30 * time.Second
	}
	if ttl > r.cfg.MaxTTL {
		ttl = r.cfg.MaxTTL
	}
	glue := map[string][]netip.Addr{}
	for _, n := range ns {
		if g, ok := sc.glue[n]; ok {
			glue[n] = g
		}
	}
	return &delegation{zone: zone, ns: ns, glue: glue, expires: time.Now().Add(ttl)}
}

// ------------------------------------------------------------------ scrubbing

type scrubbed struct {
	answer    []dns.RR
	authority []dns.RR
	glue      map[string][]netip.Addr
}

// scrub applies bailiwick rules: it keeps only records the queried zone is
// entitled to speak for, and only of the types relevant to the question.
// Everything else (the classic cache-poisoning payload) is discarded.
func scrub(resp *dns.Msg, zone, sendName string, sendType uint16, do bool) scrubbed {
	zone = dns.CanonicalName(zone)
	sendName = dns.CanonicalName(sendName)
	sc := scrubbed{glue: map[string][]netip.Addr{}}

	// Answer: follow the CNAME chain starting at the question name. The chain
	// may arrive out of order, so repeat until nothing more is accepted.
	names := map[string]bool{sendName: true}
	kept := make([]bool, len(resp.Answer))
	for pass := 0; pass <= len(resp.Answer); pass++ {
		progress := false
		for i, rr := range resp.Answer {
			if kept[i] {
				continue
			}
			h := rr.Header()
			owner := dns.CanonicalName(h.Name)
			if h.Class != dns.ClassINET || !dns.IsSubDomain(zone, owner) {
				continue
			}
			if _, isDNAME := rr.(*dns.DNAME); isDNAME {
				for n := range names {
					if n != owner && dns.IsSubDomain(owner, n) {
						kept[i], progress = true, true
						break
					}
				}
				continue
			}
			if !names[owner] {
				continue
			}
			ok := false
			switch v := rr.(type) {
			case *dns.CNAME:
				ok = true
				names[dns.CanonicalName(v.Target)] = true
			case *dns.RRSIG:
				ok = do && (v.TypeCovered == sendType || v.TypeCovered == dns.TypeCNAME || v.TypeCovered == dns.TypeDNAME)
			default:
				ok = h.Rrtype == sendType
			}
			if ok {
				kept[i], progress = true, true
			}
		}
		if !progress {
			break
		}
	}
	for i, rr := range resp.Answer {
		if kept[i] {
			sc.answer = append(sc.answer, rr)
		}
	}

	// Authority: delegations and SOAs must be for an ancestor of the name
	// and inside the zone we asked.
	nsNames := map[string]bool{}
	for _, rr := range resp.Ns {
		h := rr.Header()
		owner := dns.CanonicalName(h.Name)
		if h.Class != dns.ClassINET || !dns.IsSubDomain(zone, owner) {
			continue
		}
		switch v := rr.(type) {
		case *dns.NS:
			if dns.IsSubDomain(owner, sendName) {
				sc.authority = append(sc.authority, rr)
				nsNames[dns.CanonicalName(v.Ns)] = true
			}
		case *dns.SOA, *dns.DS:
			if dns.IsSubDomain(owner, sendName) {
				sc.authority = append(sc.authority, rr)
			}
		case *dns.NSEC, *dns.NSEC3, *dns.RRSIG:
			if do {
				sc.authority = append(sc.authority, rr)
			}
		}
	}

	// Additional: only address records that are glue for those NS names.
	for _, rr := range resp.Extra {
		var ip net.IP
		switch v := rr.(type) {
		case *dns.A:
			ip = v.A
		case *dns.AAAA:
			ip = v.AAAA
		default:
			continue
		}
		owner := dns.CanonicalName(rr.Header().Name)
		if !nsNames[owner] || !dns.IsSubDomain(zone, owner) {
			continue
		}
		if a, ok := netip.AddrFromSlice(ip); ok {
			sc.glue[owner] = append(sc.glue[owner], a.Unmap())
		}
	}
	return sc
}

// buildMsg converts an upstream result into the message that gets cached.
func buildMsg(res *upstreamResult) *dns.Msg {
	m := new(dns.Msg)
	m.Rcode = res.rcode
	m.Answer = res.answer
	for _, rr := range res.authority {
		switch v := rr.(type) {
		case *dns.SOA, *dns.NSEC, *dns.NSEC3:
			m.Ns = append(m.Ns, rr)
		case *dns.RRSIG:
			if v.TypeCovered != dns.TypeNS {
				m.Ns = append(m.Ns, rr)
			}
		}
	}
	return m
}

// ------------------------------------------------------------------- helpers

// chainTail follows the CNAMEs present in answer starting at qname. It
// returns the last name reached and whether that name has data of qtype.
func chainTail(answer []dns.RR, qname string, qtype uint16) (string, bool) {
	cur := dns.CanonicalName(qname)
	for hops := 0; hops <= len(answer); hops++ {
		next := ""
		for _, rr := range answer {
			if dns.CanonicalName(rr.Header().Name) != cur {
				continue
			}
			if rr.Header().Rrtype == qtype {
				return cur, true
			}
			if c, ok := rr.(*dns.CNAME); ok && next == "" {
				next = dns.CanonicalName(c.Target)
			}
		}
		if next == "" {
			return cur, false
		}
		cur = next
	}
	return cur, false
}

func hasSOA(rrs []dns.RR) bool { return hasRRType(rrs, dns.TypeSOA) }

func hasRRType(rrs []dns.RR, t uint16) bool {
	for _, rr := range rrs {
		if rr.Header().Rrtype == t {
			return true
		}
	}
	return false
}

func addrsFromRRs(rrs []dns.RR) []netip.Addr {
	var out []netip.Addr
	for _, rr := range rrs {
		var ip net.IP
		switch v := rr.(type) {
		case *dns.A:
			ip = v.A
		case *dns.AAAA:
			ip = v.AAAA
		default:
			continue
		}
		if a, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, a.Unmap())
		}
	}
	return out
}

func lastLabels(name string, k int) string {
	labels := dns.SplitDomainName(name)
	if k >= len(labels) {
		return name
	}
	return strings.Join(labels[len(labels)-k:], ".") + "."
}

func randomID() uint16 {
	var b [2]byte
	rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

func randomCase(s string) string {
	b := []byte(s)
	rnd := make([]byte, len(b))
	rand.Read(rnd)
	for i, c := range b {
		switch {
		case rnd[i]&1 == 1 && c >= 'a' && c <= 'z':
			b[i] = c - 32
		case rnd[i]&1 == 0 && c >= 'A' && c <= 'Z':
			b[i] = c + 32
		}
	}
	return string(b)
}
