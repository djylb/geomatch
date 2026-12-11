package geomatch

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

const asnFixture = `network,asn,name
# comment
"100.64.0.0/10",64560
::/80,64570
10.0.0.0/8,64500,"Outer, Inc."
10.1.0.0/16,64501,Inner
10.1.2.0/24,AS64502,Innermost
10.1.3.0/24,0,unrouted
192.0.2.0	192.0.2.127	64510	tab range
198.51.100.0/24,64520
198.51.101.0/24,64520
2001:db8::/32,64530,v6 outer
2001:db8:1::/48,64531
::ffff:203.0.113.0/120,64540
255.255.255.255/32,64550
`

func TestASNLookup(t *testing.T) {
	tab, err := ReadASN(strings.NewReader(asnFixture), GeoLimits{})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		addr string
		asn  uint32
	}{
		{"10.0.0.1", 64500},
		{"10.1.0.0", 64501},
		{"10.1.2.255", 64502},
		{"10.1.3.7", 64501}, // AS 0 maps to nothing: the enclosing block decides
		{"10.1.4.0", 64501},
		{"10.2.0.0", 64500},
		{"10.255.255.255", 64500},
		{"11.0.0.0", 0},
		{"192.0.2.127", 64510},
		{"192.0.2.128", 0},
		{"198.51.101.9", 64520},
		{"2001:db8::1", 64530},
		{"2001:db8:1::5", 64531},
		{"2001:db8:2::", 64530},
		{"2001:db9::", 0},
		{"203.0.113.9", 64540},
		{"::ffff:10.1.2.3", 64502},
		{"255.255.255.255", 64550},
		{"9.255.255.255", 0},
		{"100.64.1.1", 64560},
		{"::1", 64570},
	}
	for _, c := range cases {
		got, ok := tab.Lookup(netip.MustParseAddr(c.addr))
		if got != c.asn || ok != (c.asn != 0) {
			t.Errorf("%s = %d %v, want %d", c.addr, got, ok, c.asn)
		}
	}
	// v4: 5 ranges in 10/8, 192.0.2/25, merged 198.51.100-101, 203.0.113/24, the last address; v6: 3.
	if n := tab.Len(); n != 14 {
		t.Errorf("Len = %d", n)
	}
	if _, ok := (*ASNTable)(nil).Lookup(netip.MustParseAddr("10.0.0.1")); ok {
		t.Error("nil table found an AS")
	}
	if a := testing.AllocsPerRun(100, func() { tab.Lookup(netip.MustParseAddr("2001:db8:1::5")) }); a != 0 {
		t.Errorf("Lookup allocates %v", a)
	}
}

func TestASNName(t *testing.T) {
	tab, err := ReadASN(strings.NewReader(asnFixture+"10.3.0.0/16,64500,Later name\n10.4.0.0/16,64580,\"Say \"\"hi\"\"\"\n"), GeoLimits{})
	if err != nil {
		t.Fatal(err)
	}
	for asn, want := range map[uint32]string{64500: "Outer, Inc.", 64501: "Inner", 64502: "Innermost", 64510: "tab range", 64520: "", 64580: `Say "hi"`, 0: "", 1: ""} {
		if got := tab.Name(asn); got != want {
			t.Errorf("Name(%d) = %q, want %q", asn, got, want)
		}
	}
	if (*ASNTable)(nil).Name(64500) != "" {
		t.Error("nil table has a name")
	}
}

func TestASNReadErrors(t *testing.T) {
	for _, in := range []string{
		"10.0.0.0/8",
		"10.0.0.0/8,x",
		"# c\n10.0.0.0/8,,64500",
		"10.0.0.0,9.0.0.0,1",
		"10.0.0.0,::1,1",
		"10.0.0.0/8,1\nnope,1",
		"10.0.0.0/8,1\n10.255.0.0,11.0.0.0,2",
		"10.0.0.0/8," + strings.Repeat("1", maxASNLine),
	} {
		if _, err := ReadASN(strings.NewReader(in), GeoLimits{}); !errors.Is(err, ErrGeoData) {
			t.Errorf("%q: %v", in, err)
		}
	}
	if _, err := ReadASN(strings.NewReader(asnFixture), GeoLimits{MaxFileBytes: 10}); !errors.Is(err, ErrLimit) {
		t.Errorf("size limit: %v", err)
	}
}

func TestGeoDataASN(t *testing.T) {
	if _, err := NewGeoData(GeoFiles{}).ASN(); !errors.Is(err, ErrNoGeoData) {
		t.Fatalf("no file: %v", err)
	}
	dir := t.TempDir()
	name := filepath.Join(dir, "asn.csv")
	g := NewGeoData(GeoFiles{ASN: name})
	if _, err := g.ASN(); !errors.Is(err, ErrGeoData) {
		t.Fatalf("missing file: %v", err)
	}
	gen := g.Generation()
	if err := os.WriteFile(name, []byte("10.0.0.0/8,64500\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if g.Check() == gen {
		t.Error("an appearing file did not advance the generation")
	}
	tab, err := g.ASN()
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := g.ASN(); again != tab {
		t.Error("an unchanged file was read again")
	}
	gen = g.Generation()
	if err = os.WriteFile(name, []byte("10.0.0.0/8,64501,changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.Chtimes(name, time.Now(), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if g.Check() == gen {
		t.Error("a changed file did not advance the generation")
	}
	tab, err = g.ASN()
	if err != nil {
		t.Fatal(err)
	}
	if asn, _ := tab.Lookup(netip.MustParseAddr("10.0.0.1")); asn != 64501 {
		t.Errorf("after change = %d", asn)
	}

	fsg := NewGeoData(GeoFiles{FS: fstest.MapFS{"d/asn.tsv": {Data: []byte("2001:db8::\t2001:db8::ffff\tAS64530\n")}}, ASN: "d/asn.tsv"})
	tab, err = fsg.ASN()
	if err != nil {
		t.Fatal(err)
	}
	if asn, ok := tab.Lookup(netip.MustParseAddr("2001:db8::1")); !ok || asn != 64530 {
		t.Errorf("FS = %d %v", asn, ok)
	}
}

// TestRealASN reads the AS number file named by GEOMATCH_ASN, if set.
func TestRealASN(t *testing.T) {
	name := os.Getenv("GEOMATCH_ASN")
	if name == "" {
		t.Skip("GEOMATCH_ASN not set")
	}
	tab, err := NewGeoData(GeoFiles{ASN: name}).ASN()
	if err != nil {
		t.Fatal(err)
	}
	if tab.Len() == 0 {
		t.Fatal("no ranges")
	}
	t.Logf("%d ranges", tab.Len())
}
