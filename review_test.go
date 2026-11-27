package geomatch

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/fstest"
	"time"
)

func TestListPresenceRoundTrip(t *testing.T) {
	for _, in := range [][]string{nil, {}, {"# comment"}, {"full:"}} {
		c := Compiler{}
		normalized, _ := c.Normalize(in)
		parsed, _ := c.ParseRules(in)
		if (normalized == nil) != (in == nil) || (parsed == nil) != (in == nil) {
			t.Fatalf("presence changed for %#v", in)
		}
		data, err := json.Marshal(parsed)
		if err != nil {
			t.Fatal(err)
		}
		var restored []Rule
		if err = json.Unmarshal(data, &restored); err != nil {
			t.Fatal(err)
		}
		var p Policy
		if restored != nil {
			p.Allow, err = CompileRules(restored)
			if err != nil {
				t.Fatal(err)
			}
		}
		if p.Allows("sample") != (in == nil) {
			t.Fatalf("restored policy for %#v", in)
		}
	}
	var zero Live
	if (Policy{Allow: &zero}).Allows("sample") {
		t.Fatal("zero Live allowed")
	}
	if changed, err := zero.Refresh(); changed || err != nil {
		t.Fatal(changed, err)
	}
	if (Mode(255).Policy(nil)).Allows("sample") || KindsOf(RuleIP).Without(RuleIP).Has(RuleGeoIP) {
		t.Fatal("empty restriction allowed")
	}
}

type sequenceSource struct {
	versions []*Matcher
	calls    int
}

func (s *sequenceSource) Matcher() *Matcher {
	m := s.versions[s.calls%len(s.versions)]
	s.calls++
	return m
}

func TestPolicyReadsEachSourceOnce(t *testing.T) {
	s := sequenceSource{versions: []*Matcher{matchNothing, MustCompile([]string{"full:sample"})}}
	p := Policy{Allow: &s, Deny: &s}
	if p.Allows("sample") || s.calls != 1 {
		t.Fatal("Allows read inconsistent versions", s.calls)
	}
	s.calls = 0
	p.Allow = ModeAllowlist.Policy(&s).Allow
	if p.Decide("sample").Allowed || s.calls != 1 {
		t.Fatal("Decide read inconsistent versions", s.calls)
	}
}

type openFunc func(string) (fs.File, error)

func (f openFunc) Open(name string) (fs.File, error) { return f(name) }

func TestCompilePinsFile(t *testing.T) {
	data := encodeDat(datEntry{code: "A", domains: []Domain{{Value: "first"}}}, datEntry{code: "B", domains: []Domain{{Value: "second"}}})
	count := 0
	var geo *GeoData
	geo = NewGeoData(GeoFiles{Site: "site", FS: openFunc(func(name string) (fs.File, error) {
		_ = geo.Files()
		count++
		if count > 1 {
			return nil, fs.ErrNotExist
		}
		return fstest.MapFS{"site": {Data: data}}.Open(name)
	})})
	m, err := (Compiler{GeoData: geo}).Compile([]string{"geosite:a:5", "geosite:b:7", "geosite:b"})
	if err != nil {
		t.Fatal(err)
	}
	if sources := m.Sources(); count != 1 || len(sources) != 1 {
		t.Fatalf("opened %d times, sources = %v", count, sources)
	}
	for _, addr := range []string{"first:5", "second:7", "second"} {
		if _, ok := m.Find(addr); !ok || !m.Match(addr) {
			t.Fatal(addr)
		}
	}
}

func TestLiveOwnsParsedRulesAndErrors(t *testing.T) {
	geo := testGeoData(t)
	rules, _ := ParseRules([]string{"geoip:cn:5", "geosite:missing"})
	l, err := NewLiveRules(Compiler{GeoData: geo}, rules)
	for range 2 {
		var errs RuleErrors
		if !errors.As(err, &errs) {
			t.Fatal(err)
		}
		errs[0].Index = 0
		rules[0].Ports[0] = PortRange{7, 7}
		if l.Rules()[0] != "geoip:cn:5" {
			t.Fatal(l.Rules())
		}
		before := l.Matcher()
		replaceFile(t, geo.Files().IP, []byte{0x80})
		if changed, e := l.Refresh(); changed || e == nil || l.Matcher() != before {
			t.Fatal("published broken entry", e)
		}
		replaceCN(t, geo, netip.PrefixFrom(netip.AddrFrom4([4]byte{10}), 8).String())
		if _, e := l.Refresh(); e == nil || l.Rules()[0] != "geoip:cn:5" {
			t.Fatal(l.Rules(), e)
		}
		rules[0].Ports[0] = PortRange{5, 5}
		err = l.UpdateRules(rules)
	}
}

func TestLiveOwnsPathError(t *testing.T) {
	pathErr := &fs.PathError{Op: "open", Path: "site", Err: syscall.EIO}
	geo := NewGeoData(GeoFiles{Site: "site", FS: openFunc(func(string) (fs.File, error) {
		return nil, pathErr
	})})
	l, err := NewLive(Compiler{GeoData: geo}, []string{"geosite:a"})
	if !errors.Is(err, syscall.EIO) {
		t.Fatal(err)
	}
	pathErr.Err = fs.ErrNotExist
	saved := l.Err()
	if !errors.Is(saved, syscall.EIO) {
		t.Fatalf("saved error lost the syscall cause: %v", saved)
	}
	e, ok := errors.AsType[*fs.PathError](saved)
	if !ok || !errors.Is(e.Err, syscall.EIO) {
		t.Fatalf("saved path error = %v", e)
	}
	e.Err = fs.ErrPermission
	if !errors.Is(l.Err(), syscall.EIO) {
		t.Fatal("editing the returned error changed the saved error")
	}
}

func TestPrivateAndNestedDamage(t *testing.T) {
	for _, damage := range []string{"missing", "cidr", "regexp", "domain", "empty-label"} {
		t.Run(damage, func(t *testing.T) {
			name := "geo"
			site := damage == "regexp" || damage == "domain" || damage == "empty-label"
			entry := datEntry{code: "PRIVATE", cidrs: []string{netip.PrefixFrom(netip.AddrFrom4([4]byte{9}), 8).String()}}
			rule := "geoip:private"
			if site {
				entry = datEntry{code: "X", domains: []Domain{{Value: "sample"}}}
				rule = "geosite:x"
			}
			mfs := fstest.MapFS{name: {Data: encodeDat(entry)}}
			geo := NewGeoData(GeoFiles{IP: name, Site: name, FS: mfs})
			l, err := NewLive(Compiler{GeoData: geo}, []string{rule})
			if err != nil {
				t.Fatal(err)
			}
			old := l.Matcher()
			rec := appendBytesField(nil, 1, []byte(entry.code))
			switch damage {
			case "missing":
				delete(mfs, name)
			case "empty-label":
				entry.domains = append(entry.domains, Domain{Type: DomainFull, Value: "."})
				mfs[name] = &fstest.MapFile{Data: encodeDat(entry)}
			case "regexp":
				entry.domains = append(entry.domains, Domain{Type: DomainRegexp, Value: "("})
				mfs[name] = &fstest.MapFile{Data: encodeDat(entry)}
			default:
				rec = appendBytesField(rec, 2, []byte{0x80})
				mfs[name] = &fstest.MapFile{Data: appendBytesField(nil, 1, rec)}
			}
			changed, e := l.Refresh()
			if damage == "regexp" {
				var pattern *syntax.Error
				if !errors.As(e, &pattern) {
					t.Fatal(e)
				}
				pattern.Expr = "modified"
				if !errors.As(l.RefreshErr(), &pattern) || pattern.Expr == "modified" {
					t.Error("shared regexp error")
				}
			}
			if changed || !errors.Is(e, ErrGeoData) || l.RefreshErr() == nil || old != l.Matcher() {
				t.Fatalf("refresh = %t, %v", changed, e)
			}
		})
	}
}

func TestGeoBudgetsAndWire(t *testing.T) {
	cidr := appendVarintField(nil, 8, 42)
	cidr = appendBytesField(cidr, 1, []byte{1, 2, 3, 4})
	rec := appendBytesField(nil, 2, cidr)
	rec = appendBytesField(rec, 1, []byte("A"))
	data := appendBytesField(nil, 1, rec)
	for _, lim := range []GeoLimits{{}, {MaxFileBytes: 1}, {MaxRecordBytes: 1}, {MaxIndexBytes: 1}} {
		g := NewGeoData(GeoFiles{IP: "data", FS: fstest.MapFS{"data": {Data: data}}, Limits: lim})
		p, err := g.LoadIP("", "a")
		if lim == (GeoLimits{}) {
			if err != nil || len(p.Prefixes) != 1 {
				t.Fatal(p, err)
			}
		} else if !errors.Is(err, ErrLimit) {
			t.Fatal(lim, err)
		}
	}
	for _, bad := range [][]byte{{0x80}, appendTag(nil, 1<<29, wireVarint)} {
		msg := appendBytesField(nil, 1, bad)
		if _, err := indexDat(strings.NewReader(string(msg)), int64(len(msg)), GeoLimits{}); !errors.Is(err, ErrGeoData) {
			t.Fatal(err)
		}
	}
}

// TestHostAndPortBoundaries checks host parsing, including a malformed HTTP URL.
//
//goland:noinspection HttpUrlsUsage
func TestHostAndPortBoundaries(t *testing.T) {
	name := strings.Join([]string{"Bücher", "test"}, ".")
	u := url.URL{Scheme: "https", Host: strings.ReplaceAll(name, ".", "。")}
	m := MustCompile([]string{"full:" + name, "*．sample"})
	if !m.Match(u.String()) || !m.Match(u.Hostname()) || !m.Match(strings.Join([]string{"sub", "sample"}, ".")) {
		t.Fatal(u.String())
	}
	for _, bad := range []string{"a..b", "a..", "a b", strings.Repeat("a", 64), strings.Repeat("世", 64), "http://a%2fb/"} {
		if MustCompile([]string{"dotless:", "keyword:a", "*:8"}).Match(bad) {
			t.Fatal(bad)
		}
		if _, err := ParseRule(bad); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	for _, s := range []string{"full:x:0-65535", "x:0-10,11-65535"} {
		if _, err := (Compiler{NoPorts: true}).ParseRule(s); !errors.Is(err, ErrPortsDisabled) {
			t.Fatal(s, err)
		}
	}
	zoned := netip.IPv6LinkLocalAllNodes().WithZone("eth-test").String()
	for _, s := range []string{zoned, "[" + zoned + "]", "[" + zoned + "]:42"} {
		if _, err := ParseRule(s); err != nil {
			t.Fatal(err)
		}
	}
	a, _ := ParseRule("*:0-65535")
	a.Ports[0].First = 5
	b, _ := ParseRule("*:0-65535")
	if b.Ports[0].First != 0 {
		t.Fatal("shared parsed ports")
	}
}

func TestCompilerInputAndFields(t *testing.T) {
	c := Compiler{Limits: Limits{MaxRules: 1, MaxLines: 2}}
	m, err := c.Compile([]string{"geosite:missing", "full:sample", "# ignored"})
	if !errors.Is(err, ErrLimit) || !m.Match("sample") {
		t.Fatal(m.Rules(), err)
	}
	for _, r := range []Rule{{Kind: RuleFull, Value: "sample:5"}, {Kind: RuleIP, Code: "Z", Prefix: netip.PrefixFrom(netip.IPv6Unspecified(), 0)}, {Kind: RuleGeoSite, Code: "A@X"}, {Kind: RulePort, Plain: true}, {Kind: RuleKeyword, Value: "sample", Negate: true}} {
		if _, err := CompileRules([]Rule{r}); err == nil {
			t.Fatal("compiled", r)
		}
		if _, err := r.MarshalText(); err == nil {
			t.Fatal("marshaled", r)
		}
	}
}

func TestLocalFileBoundary(t *testing.T) {
	dir := t.TempDir()
	other := writeDat(t, t.TempDir(), "outside", datEntry{code: "A"})
	c := Compiler{ExtFiles: ExtLocal, GeoData: NewGeoData(GeoFiles{Dir: dir})}
	if _, err := c.ParseRule("ext:dir/../outside:A"); !errors.Is(err, ErrExtDenied) {
		t.Fatal(err)
	}
	check := func(t *testing.T, compiler Compiler) {
		t.Helper()
		for _, rule := range []string{"ext:link:A", "ext-ip:link:private", "ext-ip:link:!private"} {
			if m, e := compiler.Compile([]string{rule}); !errors.Is(e, ErrExtDenied) || errors.Is(e, ErrGeoData) || m.Len() != 0 {
				t.Fatal(rule, e)
			}
		}
	}
	t.Run("confined FS", func(t *testing.T) {
		check(t, Compiler{ExtFiles: ExtLocal, GeoData: NewGeoData(GeoFiles{FS: openFunc(func(string) (fs.File, error) { return nil, fs.ErrPermission })})})
	})
	t.Run("symlink", func(t *testing.T) {
		if err := os.Symlink(other, filepath.Join(dir, "link")); err != nil {
			t.Skip(err)
		}
		check(t, c)
	})
}

func TestGeodataHandleAndAccessChanges(t *testing.T) {
	data := encodeDat(datEntry{code: "A", domains: []Domain{{Value: "sample"}}})
	files := fstest.MapFS{"site": {Data: data, ModTime: time.Unix(1, 0)}}
	open := true
	stream := false
	g := NewGeoData(GeoFiles{FS: openFunc(func(name string) (fs.File, error) {
		if !open {
			return nil, fs.ErrPermission
		}
		if stream {
			return (&countingFS{fs: files}).Open(name)
		}
		return files.Open(name)
	}), Site: "site"})
	if _, err := g.LoadSite("", "a"); err != nil {
		t.Fatal(err)
	}
	stream = true
	if _, err := g.LoadSite("", "a"); err != nil {
		t.Fatal(err)
	}
	open = false
	l, err := NewLive(Compiler{GeoData: g}, []string{"geosite:a"})
	if err == nil {
		t.Fatal("expected permission error")
	}
	open = true
	gen := g.Generation()
	if _, err = g.LoadSite("", "a"); err != nil || gen == g.Generation() {
		t.Fatal(gen, err)
	}
	if r := g.RefreshLives(); !r.Changed() || !l.Matcher().Match("sample") {
		t.Fatal(r)
	}
}

func TestUppercaseQueryAllocations(t *testing.T) {
	m := MustCompile([]string{"full:sample", "regexp:(?-i:^abc)$", "dotless:local"})
	for _, host := range []string{"SAMPLE", "ABC", "LOCAL"} {
		if n := testing.AllocsPerRun(20, func() {
			if _, ok := m.Find(host); !ok {
				t.Fatal(host)
			}
		}); n != 0 {
			t.Fatalf("%s: %v allocations", host, n)
		}
	}
}

type streamFile struct {
	fs.File
	read int
}

func (f *streamFile) Read(p []byte) (int, error) {
	n, err := f.File.Read(p)
	f.read += n
	return n, err
}

type sizedInfo struct {
	fs.FileInfo
	size int64
}

func (i sizedInfo) Size() int64 { return i.size }

func TestStreamReadBudget(t *testing.T) {
	f, err := fstest.MapFS{"data": {Data: make([]byte, 100)}}.Open("data")
	if err != nil {
		t.Fatal(err)
	}
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	stream := &streamFile{File: f}
	o := indexFile(stream, versionOf(sizedInfo{fi, 1}), nil, GeoLimits{MaxFileBytes: 8}.defaults())
	if !errors.Is(o.err, ErrLimit) || stream.read != 9 {
		t.Fatal(o.err, stream.read)
	}
}

func TestFoundPortIsolation(t *testing.T) {
	prev := maxCover
	maxCover = 0
	t.Cleanup(func() { maxCover = prev })
	m := MustCompile([]string{"full:sample:7"})
	v, ok := m.Find("sample:7")
	if !ok || !m.ports.fallback {
		t.Fatal("expected port rule")
	}
	v.Copy().Ports[0].Last = 9
	if m.Match("sample:9") || !m.Match("sample:7") {
		t.Fatal("ported index changed")
	}
}

func TestRepeatedRegexpCandidates(t *testing.T) {
	var d domainSet
	re, err := parseHostRegexp("^aa.*z$", true)
	if err != nil {
		t.Fatal(err)
	}
	for range 70 {
		d.addCompiledRegexp(re)
	}
	d.finish()
	counts := make([]int, len(d.regexps))
	d.matchIndexed("aaaaAA", func(i int) bool { counts[i]++; return false })
	for i, n := range counts {
		if n != 1 {
			t.Errorf("regexp %d ran %d times", i, n)
		}
	}
}

func BenchmarkRepeatedRegexpLiteralMiss(b *testing.B) {
	m := MustCompile([]string{"regexp:^aa.*z$"})
	host := strings.Repeat(strings.Repeat("a", 62)+".", 3) + strings.Repeat("a", 63)
	for b.Loop() {
		m.MatchDomain(host)
	}
}

// Each measurement gets a fresh matcher, including the warm-up invocation.
func TestFirstQueryAllocations(t *testing.T) {
	const runs = 12
	geo := testGeoData(t)
	var sites [runs + 1]*Matcher
	var sets [runs + 1]IPSet
	prefix := netip.PrefixFrom(netip.AddrFrom4([4]byte{10}), 8)
	for i := range sites {
		sites[i] = mustCompile(geo, []string{"geosite:cn@cn"})
		sets[i].Add(prefix)
	}
	members, e := geo.LoadSite("", "cn")
	if e != nil {
		t.Fatal(e)
	}
	host := strings.ToUpper(members[0].Value)
	ip := prefix.Addr()
	i := 0
	n := testing.AllocsPerRun(runs, func() {
		view, ok := sites[i].FindDomain(host)
		if !ok || view.Kind() != RuleGeoSite {
			t.Fatal("missing attributed rule")
		}
		if !(Policy{Allow: &sets[i]}).AllowsIP(ip) {
			t.Fatal("updated prefix missing")
		}
		i++
	})
	if n != 0 {
		t.Fatalf("first query allocated %v", n)
	}
}

// callbackFile runs a hook on reads of a pinned file version.
type callbackFile struct {
	fs.File
	before func()
}

func (f callbackFile) ReadAt(p []byte, off int64) (int, error) {
	f.before()
	return f.File.(io.ReaderAt).ReadAt(p, off)
}

func TestConcurrentFirstIndex(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	files := func(value string) fstest.MapFS {
		return fstest.MapFS{"data": {Data: encodeDat(datEntry{code: "A", domains: []Domain{{Value: value}}})}}
	}
	old, current := files("old"), files("current")
	geo := NewGeoData(GeoFiles{Site: "data", FS: openFunc(func(name string) (fs.File, error) {
		if first.CompareAndSwap(false, true) {
			f, e := old.Open(name)
			return callbackFile{f, func() {
				select {
				case <-entered:
				default:
					close(entered)
				}
				<-release
			}}, e
		}
		return current.Open(name)
	})})
	result := make(chan *Live, 1)
	go func() {
		l, e := NewLive(Compiler{GeoData: geo}, []string{"geosite:a"})
		if e != nil {
			t.Error(e)
		}
		result <- l
	}()
	<-entered
	_, err := geo.LoadSite("", "a")
	close(release)
	l := <-result
	if err != nil || !l.Matcher().Stale() || !geo.RefreshLives().Changed() || !l.Matcher().Match("current") {
		t.Fatal("obsolete first index", err)
	}
}

func TestReviewRuleInputs(t *testing.T) {
	r := Rule{Kind: RuleKeyword, Plain: true, Value: "geosite", Ports: []PortRange{{5, 5}}}
	if _, e := r.MarshalText(); !errors.Is(e, ErrInvalidRule) {
		t.Error("ambiguous spelling", e)
	}
	for _, s := range []string{"geoip:!!a", "ext:f:!!a"} {
		if _, e := ParseRule(s); e == nil {
			t.Error(s)
		}
	}
	first := netip.IPv6LinkLocalAllNodes()
	r, e := ParseRule(first.WithZone("en").String() + "-" + first.Next().String())
	if e != nil || r.String() == first.String() {
		t.Error("lost range endpoint")
	}
	var rules []Rule
	if e = json.Unmarshal([]byte(`["full:x:0-65535"]`), &rules); e != nil {
		t.Fatal(e)
	}
	b, e := json.Marshal(rules)
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(b, &rules); e != nil {
		t.Fatal(e)
	}
	if _, e = (Compiler{NoPorts: true}).CompileRules(rules); !errors.Is(e, ErrPortsDisabled) {
		t.Error("lost explicit ports", e)
	}
}

func TestProjectedHostRegexp(t *testing.T) {
	for _, p := range []string{`(?-i:^\x{212a}z$)`, `(?-i:^[\x{212a}a]z$)`, `(?-i:^az$)`} {
		ref := regexp.MustCompile("(?i)" + p)
		m := MustCompile([]string{"regexp:" + p})
		for _, s := range []string{"KZ", "kz", "Az", "az"} {
			if m.MatchDomain(s) != ref.MatchString(strings.ToLower(s)) {
				t.Error(p, s)
			}
		}
	}
}

func TestLiveDiagnosticOwnership(t *testing.T) {
	l, e := NewLive(Compiler{}, []string{"x:99999"})
	var se *SyntaxError
	if !errors.As(e, &se) {
		t.Fatal(e)
	}
	before := l.Err().Error()
	se.Msg = "changed"
	if l.Err().Error() != before {
		t.Error("shared SyntaxError")
	}
	l, e = NewLive(Compiler{Kinds: NoKinds}, []string{"full:x"})
	var ke *KindError
	if !errors.As(e, &ke) {
		t.Fatal(e)
	}
	ke.Kind = RulePort
	if !errors.As(l.Err(), &ke) || ke.Kind != RuleFull {
		t.Error("shared KindError")
	}
}

func TestDuplicateIndexBudget(t *testing.T) {
	data := encodeDat(datEntry{code: "A"}, datEntry{code: "A"})
	files := GeoFiles{Site: "data", FS: fstest.MapFS{"data": {Data: data}}, Limits: GeoLimits{MaxIndexBytes: 65}}
	if codes, e := NewGeoData(files).SiteCodes(""); e != nil || len(codes) != 1 {
		t.Fatal(codes, e)
	}
}

func TestGeoLimitClass(t *testing.T) {
	files := GeoFiles{Site: "data", FS: fstest.MapFS{"data": {Data: encodeDat(datEntry{code: "A"})}}, Limits: GeoLimits{MaxFileBytes: 1}}
	_, e := (Compiler{GeoData: NewGeoData(files)}).Compile([]string{"geosite:a", "full:"})
	var errs RuleErrors
	if !errors.As(e, &errs) || len(errs.Filter(ErrGeoData)) != 1 || len(errs.Filter(ErrInvalidRule)) != 1 || !errors.Is(errs[0], ErrLimit) {
		t.Fatal(e)
	}
}

func TestReadAtReentry(t *testing.T) {
	data := fstest.MapFS{"data": {Data: encodeDat(datEntry{code: "A", domains: []Domain{{Value: "sample"}}})}}
	var g *GeoData
	nested := false
	var cached *datFile
	g = NewGeoData(GeoFiles{Site: "data", FS: openFunc(func(name string) (fs.File, error) {
		f, e := data.Open(name)
		return callbackFile{f, func() {
			if nested || cached == nil {
				return
			}
			if !cached.mu.TryLock() {
				t.Error("file lock held during ReadAt")
				return
			}
			cached.mu.Unlock()
			nested = true
			if _, err := g.LoadSite("", "a"); err != nil {
				t.Error(err)
			}
			nested = false
		}}, e
	})})
	if _, e := g.SiteCodes(""); e != nil {
		t.Fatal(e)
	}
	for _, f := range g.files {
		cached = f
	}
	if _, e := (Compiler{GeoData: g}).Compile([]string{"geosite:a"}); e != nil {
		t.Fatal(e)
	}
}

func TestLiveInputBudgets(t *testing.T) {
	c := Compiler{Limits: Limits{MaxLines: 2, MaxRuleLen: 12}}
	l, e := NewLive(c, []string{strings.Repeat(" ", 4000) + "full：x", strings.Repeat("z", 100), "extra", "last"})
	check := func(e error) {
		t.Helper()
		var errs RuleErrors
		if !errors.As(e, &errs) || len(errs) != 2 || errs[0].Index != 1 || errs[1].Index != 2 || !errors.Is(e, ErrLimit) || !l.Matcher().Match("x") {
			t.Fatal(e)
		}
		if got := l.Rules(); len(got) != 2 || got[1] != "" {
			t.Fatal(got)
		}
	}
	check(e)
	check(l.UpdateRules([]Rule{{Kind: RuleFull, Value: "x"}, {Kind: RuleGeoSite, Attrs: make([]string, 500)}, {}, {}}))
}
func TestSiteValueRules(t *testing.T) {
	name := func(label string) string { return strings.Join([]string{label, "test"}, ".") }
	for _, tc := range []struct {
		prefix, value, host string
		kind                DomainType
		ok                  bool
	}{
		{"keyword:", "a。", name("a"), DomainKeyword, true},
		{"domain:", strings.ReplaceAll(name("bücher"), ".", "。"), name("BÜCHER"), DomainRoot, true},
		{"keyword:", "例子", name("例子"), DomainKeyword, true},
		{"full:", strings.Join([]string{"127", "1"}, "."), "", DomainFull, false},
	} {
		m, ruleErr := Compile([]string{tc.prefix + tc.value})
		data := encodeDat(datEntry{code: "A", domains: []Domain{{Type: tc.kind, Value: tc.value}}})
		g := NewGeoData(GeoFiles{Site: "data", FS: fstest.MapFS{"data": {Data: data}}})
		site, siteErr := (Compiler{GeoData: g}).Compile([]string{"geosite:a"})
		if ruleErr != nil || siteErr != nil {
			if tc.ok || ruleErr == nil || siteErr == nil {
				t.Error(tc, ruleErr, siteErr)
			}
			continue
		}
		if !tc.ok || !m.Match(tc.host) || !site.Match(tc.host) {
			t.Error(tc, "unexpected match or successful compilation")
		}
	}
}

func TestRefreshRevokedAccess(t *testing.T) {
	for _, batch := range []bool{false, true} {
		files := fstest.MapFS{"data": {Data: encodeDat(datEntry{code: "A", domains: []Domain{{Value: "sample"}}})}}
		readable := true
		geo := NewGeoData(GeoFiles{FS: openFunc(func(name string) (fs.File, error) {
			if !readable {
				return nil, fs.ErrPermission
			}
			return files.Open(name)
		})})
		l, err := NewLive(Compiler{GeoData: geo, ExtFiles: ExtLocal}, []string{"ext-domain:data:A"})
		if err != nil {
			t.Fatal(err)
		}
		old := l.Matcher()
		readable = false
		if batch {
			res := geo.RefreshLives()
			if len(res.Failed) != 1 || len(res.Errors) != 1 || !errors.Is(res.Errors[0], ErrExtDenied) {
				t.Fatal(res)
			}
		} else if changed, e := l.Refresh(); changed || !errors.Is(e, ErrExtDenied) {
			t.Fatal(changed, e)
		}
		if old != l.Matcher() || (Policy{Deny: l}).Allows("sample") || !errors.Is(l.RefreshErr(), fs.ErrPermission) || errors.Is(l.RefreshErr(), ErrGeoData) || l.Err() != nil {
			t.Fatal(l.Err(), l.RefreshErr())
		}
		readable = true
		if !geo.RefreshLives().Changed() || old == l.Matcher() || l.RefreshErr() != nil || !l.Matcher().Match("sample") {
			t.Fatal("failed to recover")
		}
	}
}

func TestAuthorityRuleAgreement(t *testing.T) {
	ip := netip.AddrFrom4([4]byte{192, 0, 2, 1})
	for _, input := range []string{ip.String() + ".", "https://" + ip.String() + ".:80/*", "https://sample/*", "https://[sample]/"} {
		host := HostOf(input)
		r, e := ParseRule(input)
		if host == "" {
			if e == nil {
				t.Fatalf("accepted %q as %v", input, r)
			}
			continue
		}
		if e != nil {
			t.Fatal(input, e)
		}
		m, e := CompileRules([]Rule{r})
		if e != nil || !m.Match(input) || (host == ip.String()) != (r.Kind == RuleIP) {
			t.Fatal(input, r, e)
		}
	}
}

func TestBoundedRuleDiagnostic(t *testing.T) {
	c := Compiler{Limits: Limits{MaxRuleLen: 8}}
	input := strings.Repeat("z", 32)
	_, single := c.ParseRule(input)
	_, parsed := c.ParseRules([]string{input})
	_, compiled := c.Compile([]string{input})
	for _, e := range []error{single, parsed, compiled} {
		var re *RuleError
		if !errors.As(e, &re) || !errors.Is(e, ErrLimit) || re.Rule != "" || strings.Contains(e.Error(), input) {
			t.Fatal(e)
		}
	}
}

func TestRuleViewDecode(t *testing.T) {
	m := MustCompile([]string{"full:sample:5"})
	d := (Policy{Allow: m}).DecideDomainPort("sample", 5)
	route := Routed[int]{Matched: true, Target: 7, Rule: d.Rule}
	var restored Decision
	var restoredRoute Routed[int]
	for _, record := range []struct{ in, out any }{{d, &restored}, {route, &restoredRoute}} {
		data, err := json.Marshal(record.in)
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(data, record.out); err != nil {
			t.Fatal(err)
		}
	}
	if !restored.Matched || restored.Allowed != d.Allowed || restored.Rule.String() != d.Rule.String() || restoredRoute.Target != route.Target || restoredRoute.Rule.String() != route.Rule.String() {
		t.Fatal(restored, restoredRoute)
	}
	view := d.Rule
	if err := view.UnmarshalText([]byte("full:other")); err != nil || view.String() == d.Rule.String() || !m.MatchDomainPort("sample", 5) {
		t.Fatal(err, view)
	}
	if err := view.UnmarshalText([]byte("full:")); err == nil || view.String() != "full:other" {
		t.Fatal("overwrote view on failure")
	}
}

func TestColdHostRegexp(t *testing.T) {
	for _, pat := range []string{"^sa[a-z]+$", "^(?:q{1000}|sa[a-z]+)$"} {
		m := MustCompile([]string{"regexp:" + pat})
		warmup := true
		if n := testing.AllocsPerRun(1, func() {
			if warmup {
				warmup = false
				runtime.GC()
				runtime.GC()
				return
			}
			if !m.MatchDomain("SAMPLE") {
				t.Fatal(pat)
			}
		}); n != 0 {
			t.Errorf("cold regexp allocated %v", n)
		}
	}
}

func TestColdZoneQuery(t *testing.T) {
	ip := netip.IPv6LinkLocalAllNodes()
	m := MustCompile([]string{ip.String()})
	raw := net.IP(ip.AsSlice())
	targets := []net.Addr{
		&net.TCPAddr{IP: raw, Zone: t.Name() + "-tcp"},
		&net.UDPAddr{IP: raw, Zone: t.Name() + "-udp"},
	}
	warmup := true
	if n := testing.AllocsPerRun(1, func() {
		if warmup {
			warmup = false
			return
		}
		for _, a := range targets {
			if !m.MatchNetAddr(a) {
				t.Fatal(a)
			}
		}
	}); n != 0 {
		t.Errorf("zoned addresses allocated %v", n)
	}
}

func TestHostRegexpAgainstSyntax(t *testing.T) {
	for _, pat := range []string{`\b[A-Z]+\b`, `(?-i:^S|e$)`, `(?:a?|b*)*z`, `(?s:.*)[^az]$`, `\A(?:s|a?){1,3}\z`, `\B(?:a|0)+\B`, `(?:a?){1000}z`, `(?i:\x{212a})`} {
		re, err := parseHostRegexp(pat, true)
		if err != nil {
			t.Fatal(err)
		}
		ref := regexp.MustCompile("(?i)" + pat)
		for _, host := range []string{"", "SAMPLE", "A", "aZ", "0-a", "Sa", "a0a", "K", strings.Repeat("a", 253)} {
			if re.MatchString(host) != ref.MatchString(strings.ToLower(host)) {
				t.Errorf("%q on %q", pat, host)
			}
		}
	}
}
