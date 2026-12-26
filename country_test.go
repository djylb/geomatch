package geomatch

import (
	"errors"
	"io/fs"
	"math/rand/v2"
	"net/netip"
	"sync"
	"testing"
	"testing/fstest"
	"unsafe"
)

func countryFiles(data []byte) GeoFiles {
	return GeoFiles{IP: "geoip.dat", FS: fstest.MapFS{"geoip.dat": {Data: data}}}
}

func TestCountryLookup(t *testing.T) {
	a := netip.IPv4Unspecified().Next()
	mapped := netip.AddrFrom16(a.As16())
	v6 := netip.IPv6Unspecified().Next()
	exact := func(ip netip.Addr) string { return netip.PrefixFrom(ip, ip.BitLen()).String() }
	wide := netip.PrefixFrom(a, 24).Masked().String()
	g := NewGeoData(countryFiles(encodeDat(
		datEntry{code: "US", cidrs: []string{wide, exact(a), exact(v6)}},
		datEntry{code: "ca", cidrs: []string{exact(mapped), exact(mapped)}},
		datEntry{code: "AU", cidrs: []string{netip.PrefixFrom(a, 16).Masked().String()}},
		datEntry{code: "PRIVATE", cidrs: []string{exact(a.Next())}},
		datEntry{code: "A1", cidrs: []string{exact(a.Next())}},
		datEntry{code: "BE", cidrs: []string{exact(a.Next())}, inverse: true},
	)))
	tab, err := g.Countries()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ip   netip.Addr
		want string
	}{
		{a, "CA"}, {mapped.WithZone("z"), "CA"}, {a.Next(), "US"}, {v6.WithZone("z"), "US"}, {v6.Next(), ""}, {netip.Addr{}, ""},
	} {
		if got, ok := tab.Lookup(tc.ip); got != tc.want || ok != (tc.want != "") {
			t.Fatalf("got %q, %v, want %q", got, ok, tc.want)
		}
	}
	for _, empty := range []*CountryTable{nil, {}} {
		if got, ok := empty.Lookup(a); ok || got != "" {
			t.Fatal("empty table matched")
		}
	}
	if n := testing.AllocsPerRun(100, func() { tab.Lookup(a); tab.Lookup(v6) }); n != 0 {
		t.Fatalf("allocations: %v", n)
	}
}

func TestCountriesReload(t *testing.T) {
	for _, g := range []*GeoData{nil, {}} {
		if _, err := g.Countries(); !errors.Is(err, ErrNoGeoData) {
			t.Fatal(err)
		}
	}
	files := fstest.MapFS{}
	cfg := GeoFiles{IP: "geoip.dat", FS: files}
	g := NewGeoData(cfg)
	if _, err := g.Countries(); !errors.Is(err, fs.ErrNotExist) || !errors.Is(err, ErrGeoData) {
		t.Fatal(err)
	}
	ip := netip.IPv6Unspecified()
	entry := datEntry{code: "US", cidrs: []string{netip.PrefixFrom(ip, 0).String()}}
	files[cfg.IP] = &fstest.MapFile{Data: encodeDat(entry)}
	if _, err := g.LoadIP("", "US"); err != nil {
		t.Fatal(err)
	}
	if g.files[fileKey{name: cfg.IP}].countries != nil {
		t.Fatal("eager build")
	}
	var tabs [8]*CountryTable
	var wg sync.WaitGroup
	for i := range tabs {
		wg.Go(func() {
			tab, err := g.Countries()
			if err != nil {
				t.Error(err)
			}
			tabs[i] = tab
		})
	}
	wg.Wait()
	old := tabs[0]
	for _, tab := range tabs {
		if tab != old {
			t.Fatal("unshared table")
		}
	}
	gen := g.Generation()
	files[cfg.IP] = &fstest.MapFile{Data: appendBytesField(nil, 1, appendBytesField(appendBytesField(nil, 1, []byte("US")), 2, nil))}
	if tab, err := g.Countries(); tab != nil || !errors.Is(err, ErrGeoData) {
		t.Fatalf("bad record: %v", err)
	}
	entry.code = "CA"
	files[cfg.IP] = &fstest.MapFile{Data: encodeDat(entry, datEntry{code: "PRIVATE"})}
	tab, err := g.Countries()
	if err != nil || g.Generation() == gen {
		t.Fatalf("reload: %v", err)
	}
	if code, _ := tab.Lookup(ip); code != "CA" {
		t.Fatal(code)
	}
	if code, _ := old.Lookup(ip); code != "US" {
		t.Fatal(code)
	}
	cfg.Limits.MaxFileBytes = 1
	g.SetFiles(cfg)
	if _, err := g.Countries(); !errors.Is(err, ErrLimit) {
		t.Fatal(err)
	}
}

func TestCountryScan(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	codes := []string{"US", "FR", "BR", "JP"}
	entries := make([]datEntry, 0, len(codes))
	queries := make([]netip.Addr, 0, len(codes)*100*5)
	for _, code := range codes {
		e := datEntry{code: code}
		for i := range 100 {
			ip := addrOf(u128{rng.Uint64(), rng.Uint64()}, 128)
			if i%2 == 0 {
				ip = addrOf(u128{lo: rng.Uint64()}, 32)
			}
			p := netip.PrefixFrom(ip, rng.IntN(ip.BitLen()+1)).Masked()
			e.cidrs = append(e.cidrs, p.String())
			end := lastAddr(p)
			queries = append(queries, ip, p.Addr(), p.Addr().Prev(), end, end.Next())
		}
		entries = append(entries, e)
	}
	g := NewGeoData(countryFiles(encodeDat(entries...)))
	tab, err := g.Countries()
	if err != nil {
		t.Fatal(err)
	}
	lists := make(map[string][]netip.Prefix)
	for _, e := range entries {
		geo, err := g.LoadIP("", e.code)
		if err != nil {
			t.Fatal(err)
		}
		lists[e.code] = geo.Prefixes
	}
	for i, ip := range queries {
		want, best := "", -1
		for code, list := range lists {
			for _, p := range list {
				if p.Contains(ip) && (p.Bits() > best || p.Bits() == best && code < want) {
					want, best = code, p.Bits()
				}
			}
		}
		if got, ok := tab.Lookup(ip); got != want || ok != (want != "") {
			t.Fatalf("query %d: got %q, %v, want %q", i, got, ok, want)
		}
	}
}

func BenchmarkCountry(b *testing.B) {
	rng := rand.New(rand.NewPCG(3, 4))
	const lists, prefixes = 200, 2500
	entries := make([]datEntry, 0, lists)
	queries := make([]netip.Addr, 0, lists*prefixes)
	for i := range lists {
		e := datEntry{code: string([]byte{byte('A' + i/26), byte('A' + i%26)})}
		for j := range prefixes {
			ip := addrOf(u128{lo: rng.Uint64()}, 32)
			bits := 16 + rng.IntN(13)
			if j%5 == 0 {
				ip = addrOf(u128{rng.Uint64(), rng.Uint64()}, 128)
				bits = 32 + rng.IntN(33)
			}
			e.cidrs = append(e.cidrs, netip.PrefixFrom(ip, bits).Masked().String())
			queries = append(queries, ip)
		}
		entries = append(entries, e)
	}
	cfg := countryFiles(encodeDat(entries...))
	build := func(b *testing.B) *CountryTable {
		b.Helper()
		tab, err := NewGeoData(cfg).Countries()
		if err != nil {
			b.Fatal(err)
		}
		return tab
	}
	b.Run("Build", func(b *testing.B) {
		var tab *CountryTable
		for b.Loop() {
			tab = build(b)
		}
		size := unsafe.Sizeof(*tab) +
			uintptr(cap(tab.v4))*unsafe.Sizeof(tab.v4[0]) +
			uintptr(cap(tab.v6))*unsafe.Sizeof(tab.v6[0]) +
			uintptr(cap(tab.codes))*unsafe.Sizeof(tab.codes[0]) + uintptr(2*len(tab.codes))
		b.ReportMetric(float64(size), "table-B")
	})
	b.Run("Lookup", func(b *testing.B) {
		tab := build(b)
		b.ReportAllocs()
		i := 0
		for b.Loop() {
			tab.Lookup(queries[i])
			i++
			if i == len(queries) {
				i = 0
			}
		}
	})
}
