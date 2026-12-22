package geomatch

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"testing/fstest"
)

func sequential(r Router[int], ip netip.Addr) Routed[int] {
	for i := range r.Routes {
		m := r.Routes[i].matcher()
		if m == nil {
			continue
		}
		for j := range m.probes {
			p := &m.probes[j]
			if p.match(ipTarget(ip)) {
				return Routed[int]{Target: r.Routes[i].Target, Index: i, Matched: true, Rule: RuleView{&p.rule}}
			}
		}
	}
	return Routed[int]{Target: r.Default, Index: -1}
}

func TestFlattenIP(t *testing.T) {
	rng := rand.New(rand.NewPCG(17, 21))
	randomAddr := func() netip.Addr {
		if rng.IntN(2) == 0 {
			return addrOf(u128{lo: rng.Uint64()}, 32)
		}
		return addrOf(u128{hi: rng.Uint64(), lo: rng.Uint64()}, 128)
	}
	for round := range 50 {
		r := Router[int]{Default: -1}
		ips := []netip.Addr{{}, netip.IPv4Unspecified(), netip.IPv6Unspecified(), addrOf(hostMask128(0), 128), addrOf(hostMask128(0), 32)}
		for range round % 21 {
			count := rng.IntN(8)
			rules := make([]Rule, 0, count)
			for range count {
				ip := randomAddr()
				n := rng.IntN(ip.BitLen() + 1)
				p := netip.PrefixFrom(ip, n).Masked()
				rules = append(rules, Rule{Kind: RuleIP, Prefix: p})
				end := lastAddr(p)
				ips = append(ips, p.Addr().Prev(), p.Addr(), ip, end, end.Next())
				if ip.Is4() {
					ips = append(ips, netip.AddrFrom16(ip.As16()))
				}
			}
			m, err := CompileRules(rules)
			if err != nil {
				t.Fatal(err)
			}
			r.Routes = append(r.Routes, Route[int]{Matcher: m, Target: rng.IntN(3)})
		}
		for range 100 {
			ips = append(ips, randomAddr())
		}
		checkTable(t, r, ips)
	}
}

func checkTable(t *testing.T, r Router[int], ips []netip.Addr) {
	t.Helper()
	table, err := r.FlattenIP()
	if err != nil {
		t.Fatal(err)
	}
	keep := func(d Routed[int]) bool { return d.Target == 1 }
	prefixes := table.Prefixes(keep)
	for _, ip := range ips {
		want := sequential(r, ip)
		if got := table.FindIP(ip); got != want || table.RouteIP(ip) != want.Target {
			t.Fatalf("%v: got %v, want %v", ip, got, want)
		}
		if slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(normalAddr(ip)) }) != (want.Matched && keep(want)) {
			t.Fatalf("wrong prefix coverage at %v: %v", ip, want)
		}
	}
}

func TestIPTableCategories(t *testing.T) {
	g := NewGeoData(GeoFiles{IP: "ip", ASN: "as", FS: fstest.MapFS{
		"ip": {Data: encodeDat(datEntry{code: "A", cidrs: []string{"192.0.2.0/24", "2001:db8::/32"}}, datEntry{code: "B", cidrs: []string{"192.0.2.128/25"}, inverse: true}, datEntry{code: "EMPTY"})},
		"as": {Data: []byte("192.0.2.0/25,64500\n192.0.2.0/26,64501\n")},
	}})
	ip := netip.MustParseAddr("192.0.2.1")
	mapped := netip.AddrFrom16(ip.As16())
	codes, err := g.IPCategories("", mapped)
	if err != nil || !slices.Equal(codes, []string{"A", "B"}) {
		t.Fatal(codes, err)
	}
	ips := append(make([]netip.Addr, 0, 262), netip.Addr{}, ip, mapped, netip.IPv4Unspecified(), netip.IPv6Unspecified(), netip.MustParseAddr("2001:db8::1").WithZone("z"))
	for i := range 256 {
		ips = append(ips, netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}))
	}
	for _, first := range []string{"geoip:EMPTY", "asn:64500", "asn:!64501", "geoip:!B", "geoip:B", "geoip:!A", "geoip:!EMPTY", "192.0.2.3-192.0.2.6"} {
		r := Router[int]{Routes: []Route[int]{
			{}, {Matcher: mustCompile(g, []string{"*:80", "geoip:A:53", first, first, "192.0.2.5/32"})},
			{Matcher: mustCompile(g, []string{"geoip:A", "asn:64501"}), Target: 1},
		}}
		checkTable(t, r, ips)
	}
	all := MustCompile([]string{netip.PrefixFrom(netip.IPv4Unspecified(), 0).String(), netip.PrefixFrom(netip.IPv6Unspecified(), 0).String()})
	r := Router[int]{Routes: []Route[int]{{Matcher: MustCompile([]string{"192.0.2.0/25"})}, {Matcher: mustCompile(g, []string{"geoip:A"}), Target: 1}, {Matcher: all}}}
	checkTable(t, r, ips)
	table, err := r.FlattenIP()
	if err != nil {
		t.Fatal(err)
	}
	got := table.Prefixes(func(d Routed[int]) bool { return d.Rule.Kind() == RuleGeoIP })
	if !slices.Equal(got, []netip.Prefix{netip.MustParsePrefix("192.0.2.128/25"), netip.MustParsePrefix("2001:db8::/32")}) || len(table.Prefixes(nil)) != 2 {
		t.Fatal(got)
	}
	if a := testing.AllocsPerRun(100, func() {
		for _, addr := range ips {
			table.RouteIP(addr)
			table.FindIP(addr)
		}
	}); a != 0 {
		t.Fatal(a)
	}
}

func TestIPTableUpdate(t *testing.T) {
	files := func(prefix string) GeoFiles {
		return GeoFiles{IP: "ip", FS: fstest.MapFS{"ip": {Data: encodeDat(datEntry{code: "A", cidrs: []string{prefix}})}}}
	}
	g := NewGeoData(files("192.0.2.0/24"))
	l, err := NewLive(Compiler{GeoData: g}, []string{"geoip:A"})
	if err != nil {
		t.Fatal(err)
	}
	r := Router[int]{Routes: []Route[int]{{Matcher: l, Target: 1}}}
	var current atomic.Pointer[IPTable[int]]
	if err = r.PublishIP(&current); err != nil {
		t.Fatal(err)
	}
	old := current.Load()
	ip := netip.MustParseAddr("192.0.2.1")
	g.SetFiles(files("2001:db8::/32"))
	if r.PublishIP(&current) == nil || current.Load() != old {
		t.Fatal("published stale data")
	}
	if ok, e := l.Refresh(); !ok || e != nil {
		t.Fatal(ok, e)
	}
	if err = r.PublishIP(&current); err != nil || current.Load().RouteIP(ip) != 0 || old.RouteIP(ip) != 1 {
		t.Fatal("snapshot changed", err)
	}
	if l.Update([]string{"geoip:missing"}) == nil || r.PublishIP(&current) == nil || current.Load().RouteIP(ip) != 0 {
		t.Fatal("published incomplete rules")
	}
	if l.Update([]string{"192.0.2.1"}) != nil || r.PublishIP(&current) != nil || current.Load().RouteIP(ip) != 1 {
		t.Fatal("rule update failed")
	}
}

func TestSiteCategories(t *testing.T) {
	g := NewGeoData(GeoFiles{Site: "site", FS: fstest.MapFS{"site": {Data: encodeDat(
		datEntry{code: "C", domains: []Domain{{Type: DomainRoot, Value: "bücher.example"}}},
		datEntry{code: "A", domains: []Domain{{Type: DomainKeyword, Value: "bcher"}}},
		datEntry{code: "B", domains: []Domain{{Type: DomainRegexp, Value: "^x[.]"}}},
		datEntry{code: "D", domains: []Domain{{Type: DomainFull, Value: "bücher.example"}}},
	)}}})
	codes, err := g.SiteCategories("", "X。BÜCHER.example.")
	if err != nil || !slices.Equal(codes, []string{"A", "B", "C"}) {
		t.Fatal(codes, err)
	}
	if _, err = g.SiteCategories("missing", "x.example"); err == nil {
		t.Fatal("missing data")
	}
}
