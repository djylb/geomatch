package geomatch

import (
	"bytes"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"testing"
	"testing/fstest"
)

func fuzzCompiler() Compiler { return Compiler{GeoData: NewGeoData(GeoFiles{FS: fstest.MapFS{}})} }

func FuzzCompileAndMatch(f *testing.F) {
	for _, s := range []string{"10.*", "192.168.0.0/16", "full:a.b", "*.x.y", "regexp:^a", "geoip:private", "ext:f:c@a", "[::1]:80", "dotless:"} {
		f.Add(s, "a.x.y:443")
	}
	f.Fuzz(func(t *testing.T, rule, addr string) {
		m, _ := fuzzCompiler().Compile([]string{rule, "keyword:zz", netip.PrefixFrom(netip.AddrFrom4([4]byte{10}), 8).String()})
		// Find agrees with Match, which takes another path, in every form.
		if _, ok := m.Find(addr); ok != m.Match(addr) {
			t.Fatalf("rule %q: Find(%q) = %v, Match disagrees", rule, addr, ok)
		}
		if _, ok := m.FindDomain(addr); ok != m.MatchDomain(addr) {
			t.Fatalf("rule %q: FindDomain(%q) = %v, MatchDomain disagrees", rule, addr, ok)
		}
		ip, _ := netip.ParseAddr(addr)
		if _, ok := m.FindIP(ip); ok != m.MatchIP(ip) {
			t.Fatalf("rule %q: FindIP(%v) = %v, MatchIP disagrees", rule, ip, ok)
		}
		ipt := ipTarget(ip)
		ipt.port = domainTarget(addr).port
		if _, ok := m.FindHostIP(addr, ip); ok != m.MatchHostIP(addr, ip) || ok != (m.MatchDomain(addr) || m.match(ipt, false)) {
			t.Fatalf("rule %q: FindHostIP(%q, %v) = %v disagrees", rule, addr, ip, ok)
		}
		other := MustCompile([]string{"keyword:b", "10.1.0.0/16"})
		policies := make([]Policy, 0, 8)
		for _, pr := range []Priority{DenyFirst, AllowFirst} {
			policies = append(policies, Policy{Allow: m, Priority: pr}, Policy{Deny: m, Priority: pr},
				Policy{Allow: m, Deny: other, Priority: pr}, Policy{Allow: other, Deny: m, Priority: pr})
		}
		for _, p := range policies {
			if d := p.Decide(addr); d.Allowed != p.Allows(addr) {
				t.Fatalf("rule %q: %+v Decide(%q) = %+v, Allows disagrees", rule, p, addr, d)
			}
		}
		for _, first := range []bool{false, true} {
			l := Levels{Policies: policies, FirstMatch: first, DenyUnmatched: len(rule)%2 == 0}
			d := l.Decide(addr)
			if d.Allowed != l.Allows(addr) || first && (d.Level == -1) == d.Matched {
				t.Fatalf("rule %q: Levels(FirstMatch %v).Decide(%q) = %+v, Allows %v", rule, first, addr, d, l.Allows(addr))
			}
		}
		r := Router[int]{Routes: []Route[int]{{Matcher: MustCompile([]string{"keyword:a"}), Target: 1}, {Matcher: m, Target: 2}}}
		if got := r.Find(addr); got.Target != r.Route(addr) || got.Matched != (got.Index >= 0) {
			t.Fatalf("rule %q: Router.Find(%q) = %+v, Route = %v", rule, addr, got, r.Route(addr))
		}
		_ = HostOf(addr)
	})
}

func FuzzDecodeGeoData(f *testing.F) {
	f.Add(encodeDat(datEntry{code: "CN", cidrs: []string{"1.2.3.0/24", "2001:db8::/32"}}))
	f.Add(encodeDat(datEntry{code: "X", domains: []Domain{{Type: DomainRoot, Value: "a.b", Attrs: []string{"c"}}, {Value: "kw"}}}))
	f.Fuzz(func(t *testing.T, data []byte) {
		index, err := indexDat(bytes.NewReader(data), int64(len(data)), GeoLimits{})
		if err != nil {
			return
		}
		for _, sp := range index {
			if sp.off < 0 || sp.n < 0 || sp.off+sp.n > int64(len(data)) {
				t.Fatalf("span %+v outside %d bytes", sp, len(data))
			}
			rec := data[sp.off : sp.off+sp.n]
			ip := recordKind(rec).isIP
			_, err := decodeRecord("memory", "entry", rec, ip, nil)
			if err != nil && !errors.Is(err, ErrGeoData) {
				t.Fatalf("unclassified invalid record: %v", err)
			}
			// A truncated nested field invalidates even a previously valid entry.
			broken := append(slices.Clone(rec), 0x12, 0x80)
			if _, bad := decodeRecord("memory", "entry", broken, ip, nil); !errors.Is(bad, ErrGeoData) {
				t.Fatalf("truncated record accepted: %v", bad)
			}
		}
	})
}

// FuzzSubset checks that a streamed selection agrees with the index of the
// whole file, whatever the chunk size.
func FuzzSubset(f *testing.F) {
	us := encodeDat(datEntry{code: "US", cidrs: []string{"1.2.3.0/24", "2001:db8::/32"}})
	cn := encodeDat(datEntry{code: "cn", cidrs: []string{"10.0.0.0/8"}})
	f.Add(slices.Concat(us, cn, us), "US", "CN", uint8(1))
	f.Add(slices.Concat([]byte{0x12, 2, 1, 2, 0x18, 7}, cn), "CN", "", uint8(3))        // unknown fields between records
	f.Add([]byte{0x0a, 9, 0x18, 1, 0x12, 1, 0, 0x0a, 2, 'U', 'S'}, "US", "X", uint8(2)) // code not first
	f.Add([]byte{0x0a, 2, 0x18, 1, 0x0a, 2, 0x0a, 0}, "US", "", uint8(4))               // no code, empty code
	f.Fuzz(func(t *testing.T, data []byte, a, b string, chunk uint8) {
		index, want := indexDat(bytes.NewReader(data), int64(len(data)), GeoLimits{})
		var out bytes.Buffer
		s := NewSubset(&out, false, []string{a, b}, GeoLimits{})
		var got error
		for p := range slices.Chunk(data, int(chunk)+1) {
			if _, got = s.Write(p); got != nil {
				break
			}
		}
		names, err := s.Finish()
		if got == nil {
			got = err
		}
		if (got == nil) != (want == nil) {
			t.Fatalf("subset error %v, index error %v", got, want)
		}
		if want != nil {
			return
		}
		if all := slices.Sorted(maps.Keys(index)); !slices.Equal(names, all) {
			t.Fatalf("names %q, index %q", names, all)
		}
		kept, err := indexDat(bytes.NewReader(out.Bytes()), int64(out.Len()), GeoLimits{})
		if err != nil {
			t.Fatal(err)
		}
		for code, sp := range index {
			sel, ok := kept[code]
			if ok != (code == upperASCII(a) || code == upperASCII(b)) {
				t.Fatalf("code %q kept = %v", code, ok)
			}
			if ok && !bytes.Equal(out.Bytes()[sel.off:sel.off+sel.n], data[sp.off:sp.off+sp.n]) {
				t.Fatalf("record %q changed", code)
			}
		}
	})
}
