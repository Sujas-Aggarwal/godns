# resolvd

A self-hostable **recursive DNS resolver** written in Go. It does what 1.1.1.1
and 8.8.8.8 do at their core: it starts at the root servers and walks the DNS
tree itself, instead of forwarding to someone else's resolver. One static
binary, one dependency ([`miekg/dns`](https://github.com/miekg/dns)).

## Quick start

```sh
go mod tidy                      # fetches miekg/dns and writes go.sum
go build -o resolvd .
./resolvd -listen 127.0.0.1:5353 # unprivileged port for a first try
dig @127.0.0.1 -p 5353 example.com
```

Production on port 53:

```sh
sudo install -m755 resolvd /usr/local/bin/
sudo install -m644 resolvd.service /etc/systemd/system/
sudo systemctl enable --now resolvd
```

Or with Docker: `docker compose up -d --build`.

> **Ubuntu/Debian:** `systemd-resolved` already holds `127.0.0.53:53`. Either
> bind to a specific address (`-listen 192.168.1.2:53`) or set
> `DNSStubListener=no` in `/etc/systemd/resolved.conf`.

## What it does

**Resolution**
- Full iterative resolution from built-in root hints (or `-root-hints FILE`);
  follows referrals, glue, CNAME chains, resolves out-of-zone NS names itself.
- QNAME minimisation (RFC 9156) with automatic fallback for servers that break on it.
- EDNS0 with 1232-byte UDP payload (DNS flag day 2020), automatic TCP retry on
  truncation, automatic retry without EDNS for old servers.
- Per-server smoothed-RTT tracking and exponential backoff, so the fastest
  working authoritative server is tried first and dead ones are skipped.
- Delegation cache: after the first lookup under `example.com` the root and
  `.com` servers are not asked again until the NS TTL expires.
- Concurrent identical queries are collapsed into one upstream resolution.

**Caching**
- Sharded, size-bounded LRU of complete answers. TTLs count down; configurable floor/ceiling.
- Negative caching per RFC 2308 (NXDOMAIN and NODATA use `min(SOA TTL, SOA MINIMUM)`).
- Serve-stale per RFC 8767: if authoritative servers are unreachable, expired
  answers are served (TTL 30 s) with Extended DNS Error 3.
- Prefetch of popular entries just before they expire.
- Short-lived caching of resolution failures (RFC 9520) so a broken zone isn't hammered.

**Security**
- Bailiwick scrubbing: every record from an upstream reply is dropped unless
  the queried zone may speak for it and it is relevant to the question. This is
  the main defence against cache poisoning by out-of-zone "bonus" records.
- Cryptographically random query IDs and OS-randomised source ports; optional
  0x20 case randomisation (`-0x20`).
- Upstream query budget and recursion/CNAME/referral limits per client query
  (guards against NRDelegation and CNAME-chain amplification).
- Never queries loopback, private, link-local or CGNAT nameserver addresses
  unless `-allow-private-upstream` is set.
- **Not an open resolver by default:** only loopback and private ranges may
  query. Others get REFUSED. RD=0 queries are refused (no cache snooping).
- Per-client token-bucket rate limiting (IPv6 by /64); UDP over-limit is dropped silently.
- ANY queries get a minimal answer (RFC 8482); AXFR/IXFR refused; AD is never set.
- Connection caps and timeouts on TCP/TLS/HTTP.

**Front ends:** UDP, TCP, DNS-over-TLS (`-dot-listen :853`), DNS-over-HTTPS
(`-doh-listen :443`; `/dns-query`), TLS certificates hot-reload from disk.

**Operations:** structured logging (`-log-format json`), optional query log,
Prometheus `/metrics` and `/healthz` on `127.0.0.1:9153`, graceful shutdown,
container healthcheck (`resolvd -healthcheck`), systemd unit with sandboxing.

## Configuration

Every flag can also be an environment variable: `-cache-size` is
`RESOLVD_CACHE_SIZE`. See `resolvd -h` for all of them. The important ones:

| Flag | Default | Meaning |
|---|---|---|
| `-listen` | `:53` | UDP+TCP listen addresses, comma separated |
| `-allow` | loopback + RFC1918/ULA/etc. | Client CIDRs allowed to query. `0.0.0.0/0,::/0` makes it a public resolver |
| `-rate-limit` / `-rate-burst` | 200 / 400 | Queries per second per client |
| `-cache-size` | 100000 | Max cached answers (roughly 0.5-1 KB each) |
| `-max-ttl` / `-neg-max-ttl` | 24h / 1h | TTL ceilings |
| `-serve-stale` | 24h | How long expired answers may be served when upstream is down (0 disables) |
| `-qname-min` | true | QNAME minimisation |
| `-upstream-ipv6` | false | Use IPv6 to reach authoritative servers (enable if you have working IPv6) |
| `-dot-listen`, `-doh-listen`, `-tls-cert`, `-tls-key` | off | Encrypted front ends |
| `-metrics-listen` | `127.0.0.1:9153` | Empty disables |

Public resolver checklist: `-allow 0.0.0.0/0,::/0`, keep `-rate-limit` on, put
it behind a firewall that blocks UDP reflection where you can, and expect abuse.

## Layout

```
main.go        startup, signals, housekeeping
config.go      flags + env
server.go      UDP/TCP/DoT/DoH front ends, policy (ACL, RD, ANY, EDNS, truncation)
resolver.go    iterative resolution, scrubbing, upstream exchange
cache.go       answer cache (TTL, negative, stale, prefetch)
state.go       delegation cache, server RTT stats, singleflight
ratelimit.go   token buckets          metrics.go  Prometheus text output
roothints.go   built-in root servers  *_test.go   tests
```

## Testing

`go test -race ./...` runs the resolver against a fake root/TLD/authoritative
hierarchy on `127.0.0.2-4` (Linux; skipped elsewhere): referrals, glue,
CNAMEs, NXDOMAIN/NODATA, poisoning attempts, QNAME minimisation, serve-stale,
plus UDP/TCP/DoH front-end behaviour.

## Known limitations

- **No DNSSEC validation.** With the DO bit set, DNSSEC records are passed
  through so validating clients can check them themselves, but resolvd never
  sets AD. Validation (trust anchors, DS chains, NSEC/NSEC3 proofs) is the main
  missing feature relative to 1.1.1.1/8.8.8.8. A half-working validator would
  cause spurious SERVFAILs, so it is deliberately absent rather than approximate.
- **No root priming.** Without DNSSEC an unauthenticated priming reply could be
  spoofed into replacing the root list, so the hints are static. All 13 roots
  are listed, any one is enough, and addresses change rarely; use `-root-hints`
  to update.
- No forwarding zones, local records or blocklists; no EDNS Client Subnet
  (deliberate, for privacy); no DNS cookies.
- Tested against a simulated DNS hierarchy, not yet against the live Internet.
