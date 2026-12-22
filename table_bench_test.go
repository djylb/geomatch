package geomatch

import (
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"testing"
)

// One category has ten thousand disjoint IPv4 blocks and three thousand
// IPv6 blocks. Interleave categories to exercise both hits and gaps.
func routeFixture(b *testing.B, count int) GeoFiles {
	b.Helper()
	dir := b.TempDir()
	entries := make([]datEntry, count)
	for i := range entries {
		e := &entries[i]
		e.code = fmt.Sprintf("R%d", i)
		for j := range 10000 {
			v := uint64(j*64 + i*2)
			e.cidrs = append(e.cidrs, netip.PrefixFrom(addrOf(u128{lo: v << 8}, 32), 24).String())
			if j < 3000 {
				e.cidrs = append(e.cidrs, netip.PrefixFrom(addrOf(u128{hi: v << 16}, 128), 48).String())
			}
		}
	}
	return GeoFiles{IP: writeDat(b, dir, "ip.dat", entries...)}
}

func fixtureRouter(files GeoFiles, n int) Router[int] {
	g := NewGeoData(files)
	var r Router[int]
	for i := range n {
		m := mustCompile(g, []string{fmt.Sprintf("geoip:R%d", i)})
		r.Routes = append(r.Routes, Route[int]{Matcher: m, Target: i + 1})
	}
	return r
}

func BenchmarkAddressRoutes(b *testing.B) {
	r := fixtureRouter(routeFixture(b, 20), 20)
	before := liveBytes()
	table, err := r.FlattenIP()
	if err != nil {
		b.Fatal(err)
	}
	retained := int64(liveBytes()) - int64(before)
	for _, bits := range []int{32, 128} {
		ips := make([]netip.Addr, 4096)
		for i := range ips {
			v := uint64(i*7919%3000*64 + i%40)
			ips[i] = addrOf(u128{hi: v << 16, lo: v << 8}, bits)
		}
		b.Run(fmt.Sprintf("Flat%d", bits), func(b *testing.B) {
			i := 0
			for b.Loop() {
				table.RouteIP(ips[i%len(ips)])
				i++
			}
			b.ReportMetric(float64(retained), "table-B")
		})
		b.Run(fmt.Sprintf("Sequential%d", bits), func(b *testing.B) {
			i := 0
			for b.Loop() {
				r.RouteIP(ips[i%len(ips)])
				i++
			}
		})
	}
}

func liveBytes() uint64 {
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.HeapAlloc
}

func BenchmarkRegion(b *testing.B) {
	for _, count := range []int{100000, 150000} {
		b.Run(strconv.Itoa(count), func(b *testing.B) {
			files := routeFixture(b, 1)
			names := make([]Domain, count)
			for i := range names {
				names[i] = Domain{Type: DomainRoot, Value: fmt.Sprintf("site%d.example", i)}
			}
			files.Site = writeDat(b, b.TempDir(), "site.dat", datEntry{code: "R0", domains: names})
			measureRegion(b, files, "R0")
		})
	}
	if ip, site := os.Getenv("GEOMATCH_GEOIP"), os.Getenv("GEOMATCH_GEOSITE"); ip != "" && site != "" {
		b.Run("Real", func(b *testing.B) { measureRegion(b, GeoFiles{IP: ip, Site: site}, "cn") })
	}
}

func BenchmarkFlattenIP(b *testing.B) {
	files := routeFixture(b, 20)
	r := fixtureRouter(files, 20)
	b.Run("FromMatchers", func(b *testing.B) {
		for b.Loop() {
			if _, err := r.FlattenIP(); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("FromFiles", func(b *testing.B) {
		for b.Loop() {
			if _, err := fixtureRouter(files, 20).FlattenIP(); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func measureRegion(b *testing.B, files GeoFiles, code string) {
	b.Helper()
	before := liveBytes()
	m := mustCompile(NewGeoData(files), []string{"geosite:" + code, "geoip:" + code})
	matcherBytes := int64(liveBytes()) - int64(before)
	r := Router[int]{Routes: []Route[int]{{Matcher: m, Target: 1}}}
	table, err := r.FlattenIP()
	if err != nil {
		b.Fatal(err)
	}
	retained := int64(liveBytes()) - int64(before)
	runtime.KeepAlive(table)
	for b.Loop() {
		m.MatchDomain("www.site76543.example")
	}
	b.ReportMetric(float64(matcherBytes), "matcher-B")
	b.ReportMetric(float64(retained), "live-B")
}

// BenchmarkDomainMiss probes a range of absent suffixes in a large set.
// Report the actual load factor after rounding to a power of two.
func BenchmarkDomainMiss(b *testing.B) {
	names := make(map[string]uint8, 170000)
	for i := range 170000 {
		names["site"+strconv.Itoa(i)+".example"] = nameExact | nameSub
	}
	table := newDomainTable(names)
	hosts := make([]string, 4096)
	for i := range hosts {
		hosts[i] = "x.site" + strconv.Itoa(i+len(names)) + ".example"
	}
	i := 0
	for b.Loop() {
		if table.match(hosts[i%len(hosts)]) {
			b.Fatal("unexpected match")
		}
		i++
	}
	b.ReportMetric(float64(len(names))/float64(len(table.slots)), "load")
}
