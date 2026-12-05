package geomatch

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

func TestASNRuleParse(t *testing.T) {
	cases := []struct{ in, out string }{
		{"asn:13335", "asn:13335"},
		{"ASN:as13335", "asn:13335"},
		{"asn:AS13335", "asn:13335"},
		{"asn: !AS13335 ", "asn:!13335"},
		{"asn:!13335", "asn:!13335"},
		{"asn:13335:443", "asn:13335:443"},
		{"asn:4294967295", "asn:4294967295"},
	}
	for _, c := range cases {
		r, err := ParseRule(c.in)
		if err != nil || r.Kind != RuleASN || r.String() != c.out || !r.IsIP() || r.IsDomain() {
			t.Errorf("ParseRule(%q) = %+v, %v", c.in, r, err)
			continue
		}
		back, err := ParseRule(r.String())
		if err != nil || back.String() != c.out || back.ASN != r.ASN || back.Negate != r.Negate {
			t.Errorf("round trip of %q = %+v, %v", c.in, back, err)
		}
		if text, err := r.MarshalText(); err != nil || string(text) != c.out {
			t.Errorf("MarshalText(%q) = %q, %v", c.in, text, err)
		}
	}
	for _, in := range []string{"asn:", "asn:0", "asn:AS", "asn:-1", "asn:+5", "asn:4294967296", "asn:cn", "asn:!!1", "asn:1@x"} {
		if _, err := ParseRule(in); !errors.Is(err, ErrInvalidRule) {
			t.Errorf("ParseRule(%q) = %v, want ErrInvalidRule", in, err)
		}
	}
	for _, r := range []Rule{{Kind: RuleASN}, {Kind: RuleGeoIP, Code: "CN", ASN: 1}, {Kind: RuleASN, ASN: 1, Code: "X"}} {
		if _, err := r.MarshalText(); err == nil {
			t.Errorf("MarshalText(%+v) accepted", r)
		}
	}
	if !IPKinds.Has(RuleASN) || !GeoKinds.Has(RuleASN) || DomainKinds.Has(RuleASN) || RuleASN.String() != "asn" {
		t.Error("kind sets")
	}
}

const asnRuleFile = "10.0.0.0/8,64500\n10.1.0.0/16,13335\n2001:db8::/32,13335\n192.0.2.0,192.0.2.9,13335\n"

func TestASNRuleMatch(t *testing.T) {
	geo := NewGeoData(GeoFiles{FS: fstest.MapFS{"asn.csv": {Data: []byte(asnRuleFile)}}, ASN: "asn.csv"})
	c := Compiler{GeoData: geo}
	m, err := c.Compile([]string{"asn:AS13335"})
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]bool{
		"10.1.2.3": true, "10.2.0.1": false, "2001:db8::1": true, "2001:db9::1": false,
		"::ffff:10.1.0.1": true, "::ffff:10.2.0.1": false, "192.0.2.9": true, "192.0.2.10": false,
		"example.com": false,
	} {
		if got := m.Match(addr); got != want {
			t.Errorf("asn:13335 Match(%s) = %v", addr, got)
		}
	}
	neg, err := c.Compile([]string{"asn:!13335"})
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]bool{"10.1.2.3": false, "10.2.0.1": true, "8.8.8.8": true, "2001:db8::1": false, "::ffff:10.1.0.1": false} {
		if got := neg.Match(addr); got != want {
			t.Errorf("asn:!13335 Match(%s) = %v", addr, got)
		}
	}
	ported, err := c.Compile([]string{"asn:13335:443"})
	if err != nil || !ported.Match("10.1.0.1:443") || ported.Match("10.1.0.1:80") {
		t.Errorf("asn with ports = %v", err)
	}
	ip := netip.MustParseAddr("10.1.2.3")
	if n := testing.AllocsPerRun(100, func() { _ = m.MatchIP(ip) }); n != 0 {
		t.Errorf("MatchAddr allocates %v", n)
	}
	// An AS that the file maps nothing to is skipped as a missing code.
	if _, err := c.Compile([]string{"asn:1", "10.0.0.1"}); !errors.Is(err, ErrCodeNotFound) {
		t.Errorf("unknown AS = %v", err)
	}
}

func TestASNRuleMissingFile(t *testing.T) {
	for name, geo := range map[string]*GeoData{
		"no GeoData": nil,
		"no file":    NewGeoData(GeoFiles{}),
		"missing":    NewGeoData(GeoFiles{ASN: filepath.Join(t.TempDir(), "asn.csv")}),
	} {
		m, err := Compiler{GeoData: geo}.Compile([]string{"asn:13335", "geoip:cn", "10.0.0.1"})
		var errs RuleErrors
		if !errors.As(err, &errs) || len(errs) != 2 || errs[0].Rule != "asn:13335" || errs[0].Index != 0 ||
			!errors.Is(errs[0], ErrGeoData) || errors.Is(errs[0], ErrInvalidRule) {
			t.Errorf("%s: Compile = %v", name, err)
		}
		if name != "missing" && !errors.Is(errs[0], ErrNoGeoData) {
			t.Errorf("%s: want ErrNoGeoData, got %v", name, errs[0])
		}
		if m == nil || !m.Match("10.0.0.1") || m.Match("1.1.1.1") {
			t.Errorf("%s: the other rules do not compile", name)
		}
	}
}

func TestASNRuleLive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "asn.csv")
	geo := NewGeoData(GeoFiles{ASN: path})
	l, err := NewLive(Compiler{GeoData: geo}, []string{"asn:13335", "192.0.2.1"})
	if !errors.Is(err, ErrGeoData) || !l.Matcher().Match("192.0.2.1") {
		t.Fatalf("NewLive without the file = %v", err)
	}
	replaceFile(t, path, []byte("1.1.1.0/24,13335\n"))
	if replaced, err := l.Refresh(); !replaced || err != nil || !l.Matcher().Match("1.1.1.1") {
		t.Fatalf("Refresh once the file appears = %v, %v", replaced, err)
	}
	if replaced, err := l.Refresh(); replaced || err != nil {
		t.Fatalf("Refresh without change = %v, %v", replaced, err)
	}
	replaceFile(t, path, []byte("1.0.0.0/24,13335\n1.1.1.0/24,64500\n"))
	if replaced, err := l.Refresh(); !replaced || err != nil {
		t.Fatalf("Refresh after change = %v, %v", replaced, err)
	}
	if m := l.Matcher(); m.Match("1.1.1.1") || !m.Match("1.0.0.1") {
		t.Error("changed AS number file not in use")
	}
	// Through the GeoData too, as RefreshLives does after Check.
	replaceFile(t, path, []byte("9.9.9.0/24,13335\n# padding to change size\n"))
	geo.RefreshLives()
	if m := l.Matcher(); !m.Match("9.9.9.9") || m.Match("1.0.0.1") {
		t.Error("RefreshLives did not pick up the AS number file")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if replaced, err := l.Refresh(); replaced || !errors.Is(err, ErrGeoData) || !l.Matcher().Match("9.9.9.9") {
		t.Fatalf("Refresh with a removed file = %v, %v", replaced, err)
	}
}

func TestASNPrefixes(t *testing.T) {
	tab, err := ReadASN(strings.NewReader(asnRuleFile+"10.2.0.0/16,13335\n"), GeoLimits{})
	if err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprint(tab.Prefixes(13335))
	want := "[10.1.0.0/16 10.2.0.0/16 192.0.2.0/29 192.0.2.8/31 2001:db8::/32]"
	if got != want {
		t.Errorf("Prefixes(13335) = %s, want %s", got, want)
	}
	if got := fmt.Sprint(tab.Prefixes(64500)); got != "[10.0.0.0/16 10.3.0.0/16 10.4.0.0/14 10.8.0.0/13 10.16.0.0/12 10.32.0.0/11 10.64.0.0/10 10.128.0.0/9]" {
		t.Errorf("Prefixes(64500) = %s", got)
	}
	if tab.Prefixes(1) != nil || tab.Prefixes(0) != nil || (*ASNTable)(nil).Prefixes(13335) != nil {
		t.Error("Prefixes of an unknown AS")
	}
}
