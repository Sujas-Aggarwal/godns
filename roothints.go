package main

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Built-in root hints (IANA named.root). Root server addresses change very
// rarely, and any single working root is enough to bootstrap, so a stale
// hint file keeps working for years. Override with -root-hints if needed.
var builtinRoots = []struct {
	name string
	v4   string
	v6   string
}{
	{"a.root-servers.net.", "198.41.0.4", "2001:503:ba3e::2:30"},
	{"b.root-servers.net.", "170.247.170.2", "2801:1b8:10::b"},
	{"c.root-servers.net.", "192.33.4.12", "2001:500:2::c"},
	{"d.root-servers.net.", "199.7.91.13", "2001:500:2d::d"},
	{"e.root-servers.net.", "192.203.230.10", "2001:500:a8::e"},
	{"f.root-servers.net.", "192.5.5.241", "2001:500:2f::f"},
	{"g.root-servers.net.", "192.112.36.4", "2001:500:12::d0d"},
	{"h.root-servers.net.", "198.97.190.53", "2001:500:1::53"},
	{"i.root-servers.net.", "192.36.148.17", "2001:7fe::53"},
	{"j.root-servers.net.", "192.58.128.30", "2001:503:c27::2:30"},
	{"k.root-servers.net.", "193.0.14.129", "2001:7fd::1"},
	{"l.root-servers.net.", "199.7.83.42", "2001:500:9f::42"},
	{"m.root-servers.net.", "202.12.27.33", "2001:dc3::35"},
}

func builtinRootDelegation() *delegation {
	d := &delegation{zone: ".", glue: map[string][]netip.Addr{}}
	for _, r := range builtinRoots {
		d.ns = append(d.ns, r.name)
		d.glue[r.name] = []netip.Addr{netip.MustParseAddr(r.v4), netip.MustParseAddr(r.v6)}
	}
	return d // zero expires = never expires
}

func loadRootHints(path string) (*delegation, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	d := &delegation{zone: ".", glue: map[string][]netip.Addr{}}
	zp := dns.NewZoneParser(f, ".", path)
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		owner := dns.CanonicalName(rr.Header().Name)
		switch v := rr.(type) {
		case *dns.NS:
			if owner == "." {
				d.ns = append(d.ns, dns.CanonicalName(v.Ns))
			}
		case *dns.A:
			if a, ok := netip.AddrFromSlice(v.A); ok {
				d.glue[owner] = append(d.glue[owner], a.Unmap())
			}
		case *dns.AAAA:
			if a, ok := netip.AddrFromSlice(v.AAAA); ok {
				d.glue[owner] = append(d.glue[owner], a)
			}
		}
	}
	if err := zp.Err(); err != nil {
		return nil, err
	}
	if len(d.ns) == 0 {
		return nil, fmt.Errorf("%s: no NS records for the root zone", path)
	}
	for _, ns := range d.ns {
		if len(d.glue[ns]) == 0 {
			return nil, fmt.Errorf("%s: no address for %s", path, strings.TrimSuffix(ns, "."))
		}
	}
	return d, nil
}

// delegation is the set of nameservers for a zone, learned from a referral.
type delegation struct {
	zone    string
	ns      []string
	glue    map[string][]netip.Addr
	expires time.Time
}
