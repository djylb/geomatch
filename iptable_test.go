package geomatch

import (
	"errors"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"testing/fstest"
)

func TestNilIPTable(t *testing.T) {
	var current atomic.Pointer[IPTable[int]]
	table := current.Load()
	ip := netip.IPv6Unspecified()
	if got := table.FindIP(ip); got != (Routed[int]{Index: -1}) || table.RouteIP(ip) != 0 || table.Prefixes(nil) != nil {
		t.Fatalf("unexpected result before publication: %v", got)
	}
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
	if len(table.v4) != cap(table.v4) || len(table.v6) != cap(table.v6) || len(table.rules) != cap(table.rules) {
		t.Fatal("table retained spare capacity")
	}
	keep := func(d Routed[int]) bool { return d.Target == 1 }
	prefixes := table.Prefixes(keep)
	checkCover(t, prefixes)
	all := table.Prefixes(nil)
	checkCover(t, all)
	for _, ip := range ips {
		want := r.FindIP(ip)
		if got := table.FindIP(ip); got != want || table.RouteIP(ip) != r.RouteIP(ip) {
			t.Fatalf("%v: got %v, want %v", ip, got, want)
		}
		addr := ip.Unmap().WithZone("")
		covers := func(p netip.Prefix) bool { return p.Contains(addr) }
		if slices.ContainsFunc(all, covers) != want.Matched || slices.ContainsFunc(prefixes, covers) != (want.Matched && keep(want)) {
			t.Fatalf("wrong prefix coverage at %v: %v", ip, want)
		}
	}
}

func checkCover(t *testing.T, ps []netip.Prefix) {
	t.Helper()
	for i, p := range ps {
		if !p.IsValid() || p != p.Masked() {
			t.Fatalf("invalid prefix %v", p)
		}
		if i == 0 {
			continue
		}
		prev := ps[i-1]
		if !prev.Addr().Less(p.Addr()) || prev.Overlaps(p) {
			t.Fatalf("unordered or overlapping: %v %v", prev, p)
		}
		if n := p.Bits(); n > 0 && prev.Bits() == n && netip.PrefixFrom(p.Addr(), n-1).Masked().Contains(prev.Addr()) {
			t.Fatalf("mergeable siblings: %v %v", prev, p)
		}
	}
}

func tableGeoData() *GeoData {
	return NewGeoData(GeoFiles{IP: "ip", ASN: "as", FS: fstest.MapFS{
		"ip": {Data: encodeDat(datEntry{code: "A", cidrs: []string{"192.0.2.0/24", "2001:db8::/32"}}, datEntry{code: "B", cidrs: []string{"192.0.2.128/25"}, inverse: true}, datEntry{code: "EMPTY"})},
		"as": {Data: []byte("192.0.2.0/25,64500\n192.0.2.0/26,64501\n")},
	}})
}

func TestIPTableCategories(t *testing.T) {
	g := tableGeoData()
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
	if err = r.PublishIP(&current); !errors.Is(err, ErrStaleGeoData) || !errors.Is(err, ErrGeoData) || errors.Is(err, ErrSkippedRules) || current.Load() != old {
		t.Fatal("published stale data")
	}
	if ok, e := l.Refresh(); !ok || e != nil {
		t.Fatal(ok, e)
	}
	if err = r.PublishIP(&current); err != nil || current.Load().RouteIP(ip) != 0 || old.RouteIP(ip) != 1 {
		t.Fatal("snapshot changed", err)
	}
	old = current.Load()
	if l.Update([]string{"192.0.2.1", "geoip:missing"}) == nil {
		t.Fatal("missing data accepted")
	}
	if err = r.PublishIP(&current); !errors.Is(err, ErrSkippedRules) || errors.Is(err, ErrStaleGeoData) || current.Load() != old {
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

// Exercise the first and last 256 addresses of each family. Include
// mapped and scoped forms of the same samples in every comparison.
func TestMixedIPTable(t *testing.T) {
	rng := rand.New(rand.NewPCG(101, 303))
	g := tableGeoData()
	var windows [4][256]netip.Addr
	ips := make([]netip.Addr, 0, 2*len(windows)*len(windows[0])+256)
	for i := range windows {
		width := 32
		if i >= 2 {
			width = 128
		}
		for j := range windows[i] {
			v := u128{lo: uint64(j)}
			if i%2 != 0 {
				v = hostMask128(0)
				v.lo -= uint64(255 - j)
			}
			ip := addrOf(v, width)
			windows[i][j] = ip
			if ip.Is4() {
				ips = append(ips, ip, netip.AddrFrom16(ip.As16()))
			} else {
				ips = append(ips, ip, ip.WithZone("z"))
			}
		}
	}
	for i := range 256 {
		ips = append(ips, netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}))
	}
	extras := []string{"geoip:A", "geoip:!A", "geoip:B", "geoip:!B", "asn:64500", "asn:!64501", "asn:64501:80", "*:443", "geoip:!A:53"}
	for round := range 32 {
		var set IPSet
		r := Router[int]{Default: -1, Routes: []Route[int]{{}, {Matcher: &set, Target: 1}}}
		for i := range windows {
			w := &windows[i]
			set.Add(netip.PrefixFrom(w[rng.IntN(len(w))], w[0].BitLen()-rng.IntN(6)))
		}
		for range 1 + rng.IntN(8) {
			count := rng.IntN(6) + 1
			rules := make([]string, 0, count)
			for range count {
				w := &windows[rng.IntN(len(windows))]
				lo, hi := rng.IntN(len(w)), rng.IntN(len(w))
				a, b := w[min(lo, hi)], w[max(lo, hi)]
				switch rng.IntN(4) {
				case 0:
					rules = append(rules, a.String()+"-"+b.String())
				case 1:
					rules = append(rules, netip.PrefixFrom(a, a.BitLen()-rng.IntN(9)).Masked().String())
				default:
					rules = append(rules, extras[rng.IntN(len(extras))])
				}
			}
			r.Routes = append(r.Routes, Route[int]{Matcher: mustCompile(g, rules), Target: rng.IntN(3)})
		}
		rng.Shuffle(len(r.Routes), func(i, j int) { r.Routes[i], r.Routes[j] = r.Routes[j], r.Routes[i] })
		samples := slices.Clone(ips)
		for range 16 {
			v := u128{hi: rng.Uint64(), lo: rng.Uint64()}
			samples = append(samples, addrOf(v, 32), addrOf(v, 128))
		}
		checkTable(t, r, samples)
		if round%4 == 0 {
			set.Remove(set.Prefixes()...)
			checkTable(t, r, samples)
		}
	}
}
