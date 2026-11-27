package geomatch

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"
)

// TestLegacyIPv4 checks that hosts in the legacy forms of IPv4, which system
// resolvers read as addresses, are matched as those addresses.
// The HTTP URL is a parser fixture and makes no network request.
//
//goland:noinspection HttpUrlsUsage
func TestLegacyIPv4(t *testing.T) {
	p := Policy{Deny: MustCompile([]string{"127.0.0.0/8", "geoip:private"})}
	for _, addr := range []string{"127.1:80", "2130706433:80", "0x7f.1:80", "0177.0.0.1", "0x7F000001", "127.0.1", "0:80", "http://127.1/"} {
		if p.Allows(addr) {
			t.Errorf("Allows(%q) passed the denylist", addr)
		}
	}
	// A domain query never reads an address, also in a legacy form.
	if (Policy{Allow: MustCompile([]string{"keyword:127"})}).AllowsDomain("127.1") {
		t.Error("AllowsDomain read 127.1 as a domain")
	}
	// A number is an address, which domain rules do not match.
	if MustCompile([]string{"dotless:"}).Match("10") {
		t.Error("dotless: matched the address 10")
	}
}

// TestEmptyAllowlistFailsClosed checks that an allowlist whose rules were
// all filtered out allows nothing.
func TestEmptyAllowlistFailsClosed(t *testing.T) {
	c := Compiler{Kinds: IPKinds}
	rules, err := c.ParseRules([]string{"regexp:x"})
	if err == nil || len(rules) != 0 {
		t.Fatalf("ParseRules = %v, %v", rules, err)
	}
	m, _ := c.CompileRules(rules)
	if (Policy{Allow: m}).Allows("x.com") || (Policy{Allow: m}).Allows("1.2.3.4") {
		t.Fatal("an allowlist of no rules allowed")
	}
	if !(Policy{Deny: m}).Allows("x.com") {
		t.Fatal("a denylist of no rules denied")
	}
}

// TestPlainRulesFromJSON checks that domains without a kind, decoded from
// configuration, take the PlainDomain of the Compiler that compiles them.
func TestPlainRulesFromJSON(t *testing.T) {
	var rules []Rule
	if err := json.Unmarshal([]byte(`["ok.com", ".sub.test", "keyword:kw"]`), &rules); err != nil {
		t.Fatal(err)
	}
	m, err := Compiler{PlainDomain: RuleDomain}.CompileRules(rules)
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{"ok.com": true, "www.ok.com": true, "ok.com.evil.net": false, "notok.com": false, "a.sub.test": true, "sub.test": false, "akwb": true} {
		if got := m.MatchDomain(host); got != want {
			t.Errorf("MatchDomain(%q) = %v, want %v", host, got, want)
		}
	}
	// By default, as rule lists mean it, a plain domain is a keyword.
	if !MustCompile([]string{"ok.com"}).Match("ok.com.evil.net") {
		t.Error("default plain domain is not a keyword")
	}
	if b, err := json.Marshal(rules); err != nil || string(b) != `["ok.com",".sub.test","keyword:kw"]` {
		t.Errorf("Marshal = %s", b)
	}
}

// TestInternationalizedNames checks that names are matched in their ASCII
// form.
func TestInternationalizedNames(t *testing.T) {
	m := MustCompile([]string{"domain:例子.cn", "full:Bücher.DE"})
	for _, host := range []string{"xn--fsqu00a.cn", "www.xn--fsqu00a.cn", "例子.cn", "xn--bcher-kva.de", "https://Bücher.de/"} {
		if !m.Match(host) {
			t.Errorf("Match(%q) = false", host)
		}
	}
	if got := HostOf("https://Bücher.de:443/x"); got != "xn--bcher-kva.de" {
		t.Errorf("HostOf = %q", got)
	}
	if _, err := ParseRule("full:\xff.com"); err == nil {
		t.Error("invalid UTF-8 accepted")
	}
}

// TestEmptyAttribute checks that a geosite rule with an empty attribute is
// invalid rather than the whole entry.
func TestEmptyAttribute(t *testing.T) {
	for _, s := range []string{"geosite:cn@", "geosite:cn@@ads", "ext:f.dat:cn@", "ext-domain:f.dat:cn@ads@"} {
		if _, err := ParseRule(s); !errors.Is(err, ErrInvalidRule) {
			t.Errorf("ParseRule(%q) = %v", s, err)
		}
	}
}

// TestHostOfBackslash checks that a backslash ends the host, as browsers
// read it.
// The HTTP URLs are parser fixtures and make no network requests.
//
//goland:noinspection HttpUrlsUsage
func TestHostOfBackslash(t *testing.T) {
	for in, want := range map[string]string{
		`http://evil.com\@good.com/`: "evil.com",
		`evil.com\good.com`:          "evil.com",
		`https://a.test\path`:        "a.test",
	} {
		if got := HostOf(in); got != want {
			t.Errorf("HostOf(%q) = %q, want %q", in, got, want)
		}
	}
	if (Policy{Allow: MustCompile([]string{"domain:good.com"})}).Allows(`http://evil.com\@good.com/`) {
		t.Error("allowlist passed by a backslash")
	}
}

// TestIPSet checks a set that changes while a Policy uses it.
func TestIPSet(t *testing.T) {
	var set IPSet
	p := Policy{Allow: &set}.WithName("registered")
	if p.Allows("192.0.2.1") {
		t.Fatal("empty set allowed")
	}
	set.Add(netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("::ffff:198.51.100.0/120"), netip.Prefix{})
	if !p.Allows("192.0.2.1") || !p.Allows("198.51.100.9") || p.Allows("192.0.2.2") {
		t.Fatal("set not followed")
	}
	if d := p.Decide("198.51.100.9"); d.Rule.String() != "198.51.100.0/24" || d.Name != "registered" {
		t.Fatalf("Decide = %+v", d)
	}
	if got := set.Prefixes(); len(got) != 2 || set.Len() != 2 {
		t.Fatalf("Prefixes = %v", got)
	}
	m := set.Matcher()
	if set.Matcher() != m {
		t.Fatal("unchanged set built again")
	}
	set.Remove(netip.MustParsePrefix("192.0.2.1/32"))
	if p.Allows("192.0.2.1") || set.Matcher() == m {
		t.Fatal("removal not followed")
	}
	var nilSet *IPSet
	if nilSet.Matcher() != nil {
		t.Fatal("nil IPSet")
	}

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for j := range 200 {
				a := netip.AddrFrom4([4]byte{10, byte(i), byte(j), 1})
				set.Add(netip.PrefixFrom(a, 32))
				if !p.AllowsIP(a) {
					t.Errorf("%v not allowed after Add", a)
					return
				}
			}
		})
	}
	wg.Wait()
}

// TestRefreshLivesReport checks the tags, errors and RefreshErr of Lives
// that a broken file breaks.
func TestRefreshLivesReport(t *testing.T) {
	geo := testGeoData(t)
	lives := make([]*Live, 0, 5)
	for i := range 5 {
		l, err := NewLive(Compiler{GeoData: geo}, []string{"geoip:cn"})
		if err != nil {
			t.Fatal(err)
		}
		l.SetTag(i)
		lives = append(lives, l)
	}
	replaceFile(t, geo.Files().IP, []byte{0x0a, 0xff})
	r := geo.RefreshLives()
	if len(r.Failed) != 5 || len(r.Errors) != 1 || len(r.Replaced) != 0 || !r.Changed() {
		t.Fatalf("RefreshLives = %+v; want 5 failed, one error", r)
	}
	tags := make([]int, 0, len(r.Failed))
	for _, l := range r.Failed {
		tags = append(tags, l.Tag().(int))
		if l.RefreshErr() == nil || l.Err() != nil || !l.Matcher().Match("1.2.3.4") {
			t.Fatalf("Live %v: RefreshErr %v, Err %v", l.Tag(), l.RefreshErr(), l.Err())
		}
	}
	slices.Sort(tags)
	if !slices.Equal(tags, []int{0, 1, 2, 3, 4}) {
		t.Fatalf("tags %v", tags)
	}
	replaceFile(t, geo.Files().IP, encodeDat(datEntry{code: "CN", cidrs: []string{"7.7.7.0/24"}}))
	if r := geo.RefreshLives(); len(r.Replaced) != 5 || lives[0].RefreshErr() != nil {
		t.Fatalf("after the fix: %+v, RefreshErr %v", r, lives[0].RefreshErr())
	}
}

// TestSiteAttrs checks the attributes of a geosite entry.
func TestSiteAttrs(t *testing.T) {
	geo := testGeoData(t)
	if attrs, err := geo.SiteAttrs("", "cn"); err != nil || !slices.Equal(attrs, []string{"api", "cn"}) {
		t.Fatalf("SiteAttrs = %v, %v", attrs, err)
	}
	if attrs, err := geo.SiteAttrs("geosite.dat", "google"); err != nil || len(attrs) != 0 {
		t.Fatalf("SiteAttrs of google = %v, %v", attrs, err)
	}
}

// TestDeadRulesRejected checks that rules no host could ever match are
// invalid rather than silently dead.
func TestDeadRulesRejected(t *testing.T) {
	short := strings.Join([]string{"127", "1"}, ".")
	hex := strings.Join([]string{"0x7f", "0", "0", "1"}, ".")
	for _, s := range []string{"regexp:例子", "full:" + short, "domain:" + strconv.FormatUint(127<<24|1, 10), "*." + short, short, hex} {
		if r, err := ParseRule(s); !errors.Is(err, ErrInvalidRule) {
			t.Errorf("ParseRule(%q) = %v, %v; want invalid", s, r, err)
		}
	}
	// Keywords of digits still are keywords.
	if r, err := ParseRule("keyword:127.1"); err != nil || r.Value != "127.1" {
		t.Errorf("keyword:127.1 = %v, %v", r, err)
	}
}

// TestFullWidthDots checks that the full stops that IDNA reads as dots are
// dots in hosts and rules.
func TestFullWidthDots(t *testing.T) {
	if got := HostOf("https://www.baidu。com:443/"); got != "www.baidu.com" {
		t.Errorf("HostOf = %q", got)
	}
	m := MustCompile([]string{"domain:baidu．com"})
	if !m.Match("www.baidu。com") || !m.Match("baidu.com") {
		t.Error("full-width dots not read as dots")
	}
	if got := HostOf("\xffa.COM"); got != "" {
		t.Errorf("HostOf of invalid UTF-8 = %q", got)
	}
}

// TestGeoSiteInternationalized checks that the full and domain entries of a
// geosite file written as internationalized names match, as rules and
// queries do, in their xn-- form, including the labels of keyword entries.
func TestGeoSiteInternationalized(t *testing.T) {
	dir := t.TempDir()
	site := writeDat(t, dir, "geosite.dat", datEntry{code: "IDN", domains: []Domain{
		{Type: DomainFull, Value: "Bücher.DE."},
		{Type: DomainRoot, Value: "例え。テスト"},
		{Type: DomainKeyword, Value: "Straße"},
	}})
	geo := NewGeoData(GeoFiles{Site: site})
	m := mustCompile(geo, []string{"geosite:idn"})
	for _, host := range []string{"bücher.de", "BÜCHER.de", "xn--bcher-kva.de", "例え.テスト", "www.例え。テスト", "a.xn--r8jz45g.xn--zckzah"} {
		if !m.MatchDomain(host) {
			t.Errorf("MatchDomain(%q) = false", host)
		}
	}
	name := func(labels ...string) string { return strings.Join(labels, ".") }
	if m.MatchDomain(name("www", "bücher", "de")) || !m.MatchDomain(name("straße", "de")) {
		t.Error("an entry matched more than it holds")
	}
	domains, err := geo.LoadSite("", "idn")
	if err != nil || len(domains) != 3 || domains[0].Value != name("xn--bcher-kva", "de") || domains[1].Value != name("xn--r8jz45g", "xn--zckzah") || domains[2].Value != "xn--strae-oqa" {
		t.Fatalf("LoadSite = %+v, %v", domains, err)
	}
}

// TestQueryAllocs checks that queries of ASCII hosts and addresses, also in
// the legacy forms of IPv4, allocate nothing, and internationalized names
// little.
// The HTTP URL is an allocation fixture and makes no network request.
//
//goland:noinspection HttpUrlsUsage
func TestQueryAllocs(t *testing.T) {
	m := MustCompile([]string{"10.0.0.0/8", "domain:example.com", "keyword:ads", `regexp:^foo[0-9]+\.test$`, "geoip:private"})
	p := Policy{Allow: m}
	for host, most := range map[string]float64{
		"127.1": 0, "10.1.2.3": 0, "2001:db8::1": 0, "[2001:db8::1]:443": 0, "example.com": 0,
		"www.example.com:443": 0, "foo1.test": 0, "bücher.de": 1, "http://www.bücher.de/": 1,
	} {
		for name, query := range map[string]func(){
			"Match":       func() { m.Match(host) },
			"MatchDomain": func() { m.MatchDomain(host) },
			"Find":        func() { m.Find(host) },
			"Allows":      func() { p.Allows(host) },
			"Decide":      func() { p.Decide(host) },
		} {
			if n := testing.AllocsPerRun(100, query); n > most {
				t.Errorf("%s(%q) allocates %v times, want at most %v", name, host, n, most)
			}
		}
	}
}

// TestRegexpCompiledOnce checks that the probe of a regexp: rule, which Find
// tries, shares the expression compiled for matching.
func TestRegexpCompiledOnce(t *testing.T) {
	m := MustCompile([]string{`regexp:^a+\.test$`})
	if re := m.probes[0].re; re == nil || len(m.domSets) != 1 || m.domSets[0].regexps[0] != re {
		t.Fatal("the probe compiled its own expression")
	}
	if r, ok := m.Find(strings.Join([]string{"aaa", "test"}, ".")); !ok || r.Kind() != RuleRegexp {
		t.Fatalf("Find = %v, %v", r, ok)
	}
}

// statCounter is an fs.FS that counts the calls of Stat.
type statCounter struct {
	fstest.MapFS
	stats atomic.Int64
}

func (c *statCounter) Stat(name string) (fs.FileInfo, error) {
	c.stats.Add(1)
	return c.MapFS.Stat(name)
}

// TestRefreshLivesChecksOnce checks that RefreshLives looks at each file
// once, as Check does, rather than once for every Live of the file, but for
// the file that changed.
func TestRefreshLivesChecksOnce(t *testing.T) {
	fsys := &statCounter{MapFS: fstest.MapFS{
		"geoip.dat":   {Data: encodeDat(datEntry{code: "CN", cidrs: []string{"1.2.3.0/24"}})},
		"geosite.dat": {Data: encodeDat(datEntry{code: "CN", domains: []Domain{{Type: DomainRoot, Value: "qq.com"}}})},
	}}
	geo := NewGeoData(GeoFiles{IP: "geoip.dat", Site: "geosite.dat", FS: fsys})
	lives := make([]*Live, 0, 20)
	for _, rules := range [][]string{{"geoip:cn"}, {"geosite:cn"}} {
		for range 10 {
			l, err := NewLive(Compiler{GeoData: geo}, rules)
			if err != nil {
				t.Fatal(err)
			}
			lives = append(lives, l)
		}
	}
	fsys.MapFS["geoip.dat"] = &fstest.MapFile{Data: encodeDat(datEntry{code: "CN", cidrs: []string{"7.7.7.0/24"}}), ModTime: time.Unix(1, 0)}
	fsys.stats.Store(0)
	if r := geo.RefreshLives(); len(r.Replaced) != 10 {
		t.Fatalf("RefreshLives replaced %d Lives, want the 10 of geoip:cn", len(r.Replaced))
	}
	// Check looks at both files, and the first Live at the changed one.
	if n := fsys.stats.Load(); n > 3 {
		t.Errorf("RefreshLives looked at the files %d times, want at most 3", n)
	}
	if !lives[0].Matcher().Match("7.7.7.7") || !lives[10].Matcher().Match("qq.com") {
		t.Error("Lives do not follow the files")
	}
}
