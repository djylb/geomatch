package geomatch

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// datEntry is one entry of a test geodata file: CIDRs for geoip, domains for
// geosite.
type datEntry struct {
	code    string
	cidrs   []string
	inverse bool
	domains []Domain
}

// writeDat writes entries as a GeoIPList or GeoSiteList file into dir and
// returns its path.
func writeDat(tb testing.TB, dir, name string, entries ...datEntry) string {
	tb.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, encodeDat(entries...), 0o600); err != nil {
		tb.Fatal(err)
	}
	return path
}

func encodeDat(entries ...datEntry) []byte {
	var out []byte
	for _, e := range entries {
		rec := appendBytesField(nil, 1, []byte(e.code))
		for _, c := range e.cidrs {
			p := netip.MustParsePrefix(c)
			cidr := appendBytesField(nil, 1, p.Addr().AsSlice())
			cidr = appendVarintField(cidr, 2, uint64(p.Bits()))
			rec = appendBytesField(rec, 2, cidr)
		}
		if e.inverse {
			rec = appendVarintField(rec, 3, 1)
		}
		for _, d := range e.domains {
			var dom []byte
			if d.Type != DomainKeyword {
				dom = appendVarintField(dom, 1, uint64(d.Type))
			}
			dom = appendBytesField(dom, 2, []byte(d.Value))
			for _, a := range d.Attrs {
				dom = appendBytesField(dom, 3, appendBytesField(nil, 1, []byte(a)))
			}
			rec = appendBytesField(rec, 2, dom)
		}
		out = appendBytesField(out, 1, rec)
	}
	return out
}

func testGeoData(tb testing.TB) *GeoData {
	tb.Helper()
	dir := tb.TempDir()
	ip := writeDat(tb, dir, "geoip.dat",
		datEntry{code: "CN", cidrs: []string{"1.2.3.0/24", "2001:db8::/32", "::ffff:5.6.7.0/120"}},
		datEntry{code: "US", cidrs: []string{"8.8.8.0/24"}},
		datEntry{code: "ODD", cidrs: []string{"9.9.9.0/24"}, inverse: true},
	)
	site := writeDat(tb, dir, "geosite.dat",
		datEntry{code: "CN", domains: []Domain{
			{Type: DomainRoot, Value: "qq.com", Attrs: []string{"cn"}},
			{Type: DomainFull, Value: "Exact.CN"},
			{Type: DomainKeyword, Value: "baidu"},
			{Type: DomainRegexp, Value: `^api\d+\.example\.org$`, Attrs: []string{"cn", "api"}},
		}},
		datEntry{code: "GOOGLE", domains: []Domain{{Type: DomainRoot, Value: "google.com"}}},
	)
	return NewGeoData(GeoFiles{IP: ip, Site: site})
}

func TestHostOf(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM":                        "example.com",
		"example.com.":                       "example.com",
		"example.com:443":                    "example.com",
		"https://user:pw@Example.com:8443/x": "example.com",
		"[2001:DB8::1]:443":                  "2001:db8::1",
		"2001:db8::1":                        "2001:db8::1",
		"fe80::1%eth0":                       "fe80::1",
		"192.0.2.1:80":                       "192.0.2.1",
		" host/path?q#f ":                    "host",
		"//User@Example.com:80/x":            "example.com",
		"//[::1]/x":                          "::1",
		"[::1":                               "",
		"":                                   "",
	} {
		if got := HostOf(in); got != want {
			t.Errorf("HostOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCompileRules(t *testing.T) {
	m, err := Compile([]string{
		"# comment", "; comment", "",
		"192.0.2.1", "[2001:db8::7]:443", "10.0.0.0/8", "172.16.*", "2001:db8:1::/48",
		"full:Exact.example", "domain:root.example", "*sub.example", "*.only.example",
		"keyword:word", "plainkey", "regexp:^re[0-9]+\\.", "dotless:intra",
		"DOMAIN：upper.example",
	})
	if err != nil {
		t.Fatalf("Compile() error = %v", err)
	}
	if m.Len() != 14 || !m.HasIPRules() || !m.HasDomainRules() {
		t.Fatalf("Len() = %d", m.Len())
	}
	for addr, want := range map[string]bool{
		"192.0.2.1":                true,
		"192.0.2.2":                false,
		"[2001:db8::7]:443":        true,
		"[2001:db8::7]:80":         false, // the rule's port is 443
		"10.255.0.1:22":            true,
		"::ffff:10.1.1.1":          true,
		"172.16.9.9":               true,
		"172.17.0.1":               false,
		"2001:db8:1:ff::1":         true,
		"exact.example":            true,
		"a.exact.example":          false,
		"root.example":             true,
		"a.b.root.example":         true,
		"xroot.example":            false,
		"sub.example":              true,
		"x.sub.example":            true,
		"only.example":             false,
		"x.only.example":           true,
		"swordfish.test":           true,
		"plainkey.net":             true,
		"re42.test":                true,
		"RE42.TEST:443":            true,
		"intranet":                 true,
		"intranet.local":           false,
		"upper.example":            true,
		"https://a.upper.example/": true,
		"other.test":               false,
		"":                         false,
	} {
		if got := m.Match(addr); got != want {
			t.Errorf("Match(%q) = %v, want %v", addr, got, want)
		}
	}
	if m.MatchDomain("192.0.2.1") || !m.MatchIP(netip.MustParseAddr("192.0.2.1")) {
		t.Error("MatchDomain/MatchIP mix up addresses and names")
	}
	dotless := MustCompile([]string{"dotless:"})
	if !dotless.Match("localhost") || dotless.Match("a.b") {
		t.Error("dotless: without a value")
	}
	var nilMatcher *Matcher
	if nilMatcher.Match("x") || nilMatcher.MatchIP(netip.MustParseAddr("1.1.1.1")) || nilMatcher.Len() != 0 {
		t.Error("nil Matcher matched")
	}
}

func TestCompileErrors(t *testing.T) {
	bad := []string{
		"10.*.1.*", "*.*", "foo*bar", "1.2.3.4/33", "full:", "domain:1.2.3.4", "regexp:(",
		"dotless:a.b", "geoip:", "geosite:", "geoip:cn", "ext:file", "ext::code", "keyword:a b",
	}
	m, err := Compile(append([]string{"192.0.2.1"}, bad...))
	if m == nil || err == nil {
		t.Fatalf("Compile() = %v, %v; want a Matcher and errors", m, err)
	}
	if m.Len() != 1 || !m.Match("192.0.2.1") {
		t.Fatalf("valid rule lost: Len() = %d", m.Len())
	}
	causes := err.(interface{ Unwrap() []error }).Unwrap()
	ruleErrs := make([]string, 0, len(causes))
	for _, e := range causes {
		var re *RuleError
		if !errors.As(e, &re) {
			t.Fatalf("error %v is not a *RuleError", e)
		}
		ruleErrs = append(ruleErrs, re.Rule)
	}
	if !slices.Equal(ruleErrs, bad) {
		t.Fatalf("errors for %q, want %q", ruleErrs, bad)
	}
	var geoErr *RuleError
	if !errors.As(err, &geoErr) || !strings.Contains(err.Error(), `rules[11] "geoip:cn"`) {
		t.Fatalf("error text = %v", err)
	}
	if _, err := Compile([]string{"geoip:cn"}); !errors.Is(err, ErrNoGeoData) {
		t.Fatalf("geoip without a file: %v, want %v", err, ErrNoGeoData)
	}
	defer func() {
		if recover() == nil {
			t.Error("MustCompile did not panic")
		}
	}()
	MustCompile([]string{"full:"})
}

func TestGeoRules(t *testing.T) {
	geo := testGeoData(t)
	dir := filepath.Dir(geo.Files().IP)
	m, err := Compiler{GeoData: geo}.Compile([]string{"geoip:cn", "geoip:!us", "geosite:cn@api", "GEOSITE:google", "geoip:private"})
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]bool{
		"1.2.3.4":           true,
		"[2001:db8::1]:443": true,
		"5.6.7.8":           true, // IPv4-mapped prefix in the file
		"8.8.8.8":           false,
		"9.9.9.9":           true, // not US
		"192.168.1.1":       true, // built-in private
		"api7.example.org":  true,
		"qq.com":            false, // lacks the api attribute
		"mail.google.com":   true,
	} {
		if got := m.Match(addr); got != want {
			t.Errorf("Match(%q) = %v, want %v", addr, got, want)
		}
	}
	// geoip:!us matches everything outside US, so restrict to US alone.
	us := mustCompile(geo, []string{"geoip:us", "geoip:odd"})
	if !us.Match("8.8.8.8") || !us.Match("1.1.1.1") || us.Match("9.9.9.9") {
		t.Error("reverse_match entry not inverted")
	}

	site := mustCompile(geo, []string{"geosite:cn"})
	for host, want := range map[string]bool{
		"qq.com": true, "www.qq.com": true, "exact.cn": true, "a.exact.cn": false,
		"news.baidu.com": true, "API1.example.org": true, "api.example.org": false,
	} {
		if got := site.Match(host); got != want {
			t.Errorf("geosite:cn Match(%q) = %v, want %v", host, got, want)
		}
	}

	// ext: reads either kind of file, relative to the default files.
	ext := mustCompile(geo, []string{"ext:geoip.dat:cn", "ext:geosite.dat:google", "ext-ip:" + geo.Files().IP + ":us", "ext-domain:geosite.dat:cn@cn"})
	for addr, want := range map[string]bool{"1.2.3.4": true, "8.8.8.8": true, "google.com": true, "qq.com": true, "exact.cn": false} {
		if got := ext.Match(addr); got != want {
			t.Errorf("ext Match(%q) = %v, want %v", addr, got, want)
		}
	}
	if _, err := (Compiler{GeoData: NewGeoData(GeoFiles{Dir: dir})}).Compile([]string{"ext:geosite.dat:cn@x@y", "ext:geoip.dat:cn@x", "ext:geosite.dat:!cn"}); err == nil {
		t.Error("invalid ext: rules accepted")
	}
	if _, err := (Compiler{GeoData: geo}).Compile([]string{"geoip:nope"}); !errors.Is(err, ErrCodeNotFound) {
		t.Errorf("unknown code error = %v", err)
	}
}

func TestGeoDataCodesAndReload(t *testing.T) {
	geo := testGeoData(t)
	codes, err := geo.IPCodes("")
	if err != nil || !slices.Equal(codes, []string{"CN", "ODD", "US"}) {
		t.Fatalf("Codes = %v, %v", codes, err)
	}
	if codes, _ := geo.SiteCodes(""); !slices.Equal(codes, []string{"CN", "GOOGLE"}) {
		t.Fatalf("SiteCodes(\"\") = %v", codes)
	}

	// A rewritten file is indexed again.
	if err := os.WriteFile(geo.Files().IP, encodeDat(datEntry{code: "CN", cidrs: []string{"7.7.7.0/24"}}), 0o600); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Minute)
	if err := os.Chtimes(geo.Files().IP, later, later); err != nil {
		t.Fatal(err)
	}
	if cn, err := geo.LoadIP("", "cn"); err != nil || len(cn.Prefixes) != 1 || cn.Prefixes[0].String() != "7.7.7.0/24" {
		t.Fatalf("LoadIP after rewrite = %v, %v", cn, err)
	}
	geo.Reset()
	if _, err := geo.LoadIP("", "us"); !errors.Is(err, ErrCodeNotFound) {
		t.Fatalf("LoadIP(us) after rewrite = %v", err)
	}

	// PRIVATE falls back to the built-in ranges.
	if p, err := (NewGeoData(GeoFiles{})).LoadIP("", "private"); err != nil || len(p.Prefixes) == 0 {
		t.Fatalf("built-in private = %v, %v", p, err)
	}
	if err := os.WriteFile(geo.Files().IP, []byte{0x0a, 0x10, 1}, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := geo.LoadIP("", "cn"); !errors.Is(err, errProto) {
		t.Fatalf("truncated file error = %v", err)
	}
}

func TestSplitExt(t *testing.T) {
	for in, want := range map[string][2]string{
		"geo.dat:cn":                 {"geo.dat", "cn"},
		` C:\geo\site.dat : cn@ads `: {`C:\geo\site.dat`, "cn@ads"},
		"/a:b/geo.dat:!cn":           {"/a:b/geo.dat", "!cn"},
	} {
		file, code, err := splitExt(in)
		if err != nil || file != want[0] || code != want[1] {
			t.Errorf("splitExt(%q) = %q, %q, %v", in, file, code, err)
		}
	}
	for _, in := range []string{"geo.dat", ":cn", "geo.dat:"} {
		if _, _, err := splitExt(in); err == nil {
			t.Errorf("splitExt(%q) accepted", in)
		}
	}
}

func TestPolicy(t *testing.T) {
	m := MustCompile([]string{"10.0.0.0/8", "domain:example.com"})
	for _, tt := range []struct {
		mode       Mode
		in, out    bool
		ip, notOut bool
	}{
		{ModeOff, true, true, true, true},
		{ModeAllowlist, true, false, true, false},
		{ModeDenylist, false, true, false, true},
		{Mode(9), false, false, false, false},
	} {
		p := tt.mode.Policy(m)
		if p.Allows("www.example.com:443") != tt.in || p.Allows("other.test") != tt.out ||
			p.AllowsIP(netip.MustParseAddr("10.1.1.1")) != tt.ip || p.AllowsIP(netip.MustParseAddr("8.8.8.8")) != tt.notOut {
			t.Errorf("%v policy decided wrongly", tt.mode)
		}
	}
	if ModeAllowlist.Policy(nil).Allows("x") || !ModeDenylist.Policy(nil).Allows("x") || ModeAllowlist.Policy((*Live)(nil)).Allows("x") {
		t.Error("policy without rules")
	}
	if ModeAllowlist.String() != "allowlist" || Mode(9).String() != "mode 9" {
		t.Error("Mode.String")
	}
}

func TestParseRules(t *testing.T) {
	rules, err := ParseRules([]string{"a.test", "", "  # c", "full:", "; d", "10.0.0.0/8", "foo*bar"})
	if got := fmt.Sprint(rules); got != "[a.test 10.0.0.0/8]" || !rules[0].Plain {
		t.Errorf("ParseRules() rules = %s", got)
	}
	var errs RuleErrors
	if !errors.As(err, &errs) {
		t.Fatalf("ParseRules() error = %v", err)
	}
	indexes := make([]int, 0, len(errs))
	for _, e := range errs {
		indexes = append(indexes, e.Index)
	}
	var re *RuleError
	if !errors.As(err, &re) || re.Index != 3 || !errors.Is(err, errEmptyValue) {
		t.Errorf("errors.As(*RuleError) = %v", re)
	}
	if !slices.Equal(indexes, []int{3, 6}) {
		t.Errorf("ParseRules() error indexes = %v, want [3 6]", indexes)
	}
	if rules, err := ParseRules(nil); rules != nil || err != nil {
		t.Errorf("ParseRules(nil) = %v, %v", rules, err)
	}
}

// TestIPSetAgainstNaive compares the range set with a scan of the prefixes.
func TestIPSetAgainstNaive(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for range 50 {
		var b ipSetBuilder
		n := r.IntN(40) + 1
		prefixes := make([]netip.Prefix, 0, n)
		for range n {
			var p netip.Prefix
			if r.IntN(2) == 0 {
				a := netip.AddrFrom4([4]byte{byte(r.IntN(4)), byte(r.IntN(256)), byte(r.IntN(256)), byte(r.IntN(256))})
				p = netip.PrefixFrom(a, r.IntN(33)).Masked()
			} else {
				var raw [16]byte
				raw[0], raw[15] = byte(r.IntN(3)), byte(r.IntN(256))
				p = netip.PrefixFrom(netip.AddrFrom16(raw), r.IntN(129)).Masked()
			}
			prefixes = append(prefixes, p)
			b.addPrefix(p)
		}
		set := b.build()
		for range 500 {
			var a netip.Addr
			if r.IntN(2) == 0 {
				a = netip.AddrFrom4([4]byte{byte(r.IntN(4)), byte(r.IntN(256)), byte(r.IntN(256)), byte(r.IntN(256))})
			} else {
				var raw [16]byte
				raw[0], raw[15] = byte(r.IntN(3)), byte(r.IntN(256))
				a = netip.AddrFrom16(raw)
			}
			want := slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(a) })
			if got := set.contains(a); got != want {
				t.Fatalf("contains(%v) = %v, want %v for %v", a, got, want, prefixes)
			}
		}
	}
	var b ipSetBuilder
	b.addPrefix(netip.MustParsePrefix("0.0.0.0/0"))
	b.addPrefix(netip.MustParsePrefix("::/0"))
	b.addPrefix(netip.MustParsePrefix("255.255.255.255/32"))
	if set := b.build(); set.ranges() != 2 || !set.contains(netip.MustParseAddr("255.255.255.255")) || !set.contains(netip.IPv6Unspecified()) {
		t.Fatal("full ranges")
	}
}

// TestRealGeoData checks real files when GEOMATCH_GEOIP and GEOMATCH_GEOSITE
// name them.
func TestRealGeoData(t *testing.T) {
	ip, site := os.Getenv("GEOMATCH_GEOIP"), os.Getenv("GEOMATCH_GEOSITE")
	if ip == "" || site == "" {
		t.Skip("set GEOMATCH_GEOIP and GEOMATCH_GEOSITE to geoip.dat and geosite.dat")
	}
	geo := NewGeoData(GeoFiles{IP: ip, Site: site})
	ipCodes, err := geo.IPCodes("")
	if err != nil {
		t.Fatal(err)
	}
	siteCodes, err := geo.SiteCodes(site)
	if err != nil {
		t.Fatal(err)
	}
	for i, code := range ipCodes {
		if i != 0 && code != "TELEGRAM" && code != "CLOUDFLARE" && code != "CN" {
			continue
		}
		rec, e := geo.LoadIP("", code)
		if e != nil {
			t.Fatal(e)
		}
		m := mustCompile(geo, []string{"geoip:" + code})
		// Exercise membership and the adjacent address using the actual record.
		probes := []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()}
		if len(rec.Prefixes) > 0 {
			p := rec.Prefixes[len(rec.Prefixes)/2]
			probes = append(probes, p.Masked().Addr(), lastAddr(p).Next())
		}
		for _, addr := range probes {
			if !addr.IsValid() {
				continue
			}
			member := slices.ContainsFunc(rec.Prefixes, func(p netip.Prefix) bool { return normalPrefix(p).Contains(normalAddr(addr)) })
			if m.MatchIP(addr) != (member != rec.Inverse) {
				t.Errorf("wrong membership for %v in %s", addr, code)
			}
		}
	}
	for i, code := range siteCodes {
		if i != 0 && code != "CN" && code != "GOOGLE" {
			continue
		}
		domains, e := geo.LoadSite("", code)
		if e != nil {
			t.Fatal(e)
		}
		m := mustCompile(geo, []string{"geosite:" + code})
		for _, d := range domains {
			if d.Type == DomainFull || d.Type == DomainRoot {
				if !m.MatchDomain(d.Value) {
					t.Fatalf("missing member of %s", code)
				}
				break
			}
		}
	}

	// Categories and attributes of common rule sets, including codes with !.
	rules := []string{
		"geosite:geolocation-!cn", "geosite:tld-!cn", "geosite:category-games@cn", "geosite:google@cn",
		"geosite:apple-cn", "geosite:china-list", "geosite:gfw", "geosite:private",
		"geoip:telegram", "geoip:cloudflare", "ext:" + site + ":tld-!cn",
	}
	_, err = Compiler{GeoData: geo}.Compile(rules)
	if err != nil {
		var skipped RuleErrors
		if !errors.As(err, &skipped) || len(skipped.Filter(ErrCodeNotFound)) != len(skipped) {
			t.Fatal(err)
		}
		t.Logf("optional categories absent: %v", err)
	}
	// A file may define additional special-use ranges. Compilation must use
	// the complete record when present and the built-in ranges when absent.
	file, err := geo.LoadIP("", "private")
	if err != nil {
		t.Fatal(err)
	}
	var fb ipSetBuilder
	for _, p := range file.Prefixes {
		fb.addPrefix(p)
	}
	compiled := mustCompile(geo, []string{"geoip:private"}).probes[0].geo
	if (compiled == builtinPrivate()) == slices.Contains(ipCodes, "PRIVATE") {
		t.Fatal("incorrect PRIVATE fallback")
	}
	if want := fb.build(); file.Inverse != compiled.inverse || !slices.Equal(want.v4, compiled.set.v4) || !slices.Equal(want.v6, compiled.set.v6) {
		t.Fatal("compiled PRIVATE differs from loaded prefixes")
	}
}

// mustCompile is MustCompile with geodata.
func mustCompile(geo *GeoData, rules []string) *Matcher {
	m, err := Compiler{GeoData: geo}.Compile(rules)
	if err != nil {
		panic(err)
	}
	return m
}
