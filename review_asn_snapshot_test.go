package geomatch

import (
	"fmt"
	"io/fs"
	"net/netip"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// Each Open returns a complete immutable version, as atomic file replacement
// does. No timing or concurrent filesystem mutation is needed.
type reviewASNVersionsFS struct {
	versions []fstest.MapFS
	opens    int
}

func (f *reviewASNVersionsFS) Open(name string) (fs.File, error) {
	at := min(f.opens, len(f.versions)-1)
	f.opens++
	return f.versions[at].Open(name)
}

func reviewASNVersion(data string, second int64) fstest.MapFS {
	return fstest.MapFS{"asn.csv": {Data: []byte(data), ModTime: time.Unix(second, 0)}}
}

func TestReviewASNCompilePinsOneVersion(t *testing.T) {
	old := "192.0.2.0/25,64500\n192.0.2.128/25,64501\n"
	updated := "192.0.2.0/25,64501\n192.0.2.128/25,64500\n"
	fsys := &reviewASNVersionsFS{versions: []fstest.MapFS{reviewASNVersion(old, 1), reviewASNVersion(updated, 2)}}
	geo := NewGeoData(GeoFiles{FS: fsys, ASN: "asn.csv"})
	m, err := (Compiler{GeoData: geo}).Compile([]string{"asn:64500", "asn:64501"})
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"192.0.2.1", "192.0.2.129"} {
		ip := netip.MustParseAddr(text)
		if !m.MatchIP(ip) {
			t.Errorf("one compilation lost %v across ASN file replacement", ip)
		}
	}
	if fsys.opens != 1 {
		t.Errorf("opened ASN file %d times in one compile; want 1", fsys.opens)
	}
	// A new compilation must still see a subsequent version.
	next, err := (Compiler{GeoData: geo}).Compile([]string{"asn:64500"})
	if err != nil {
		t.Fatal(err)
	}
	if !next.MatchIP(netip.MustParseAddr("192.0.2.129")) || next.MatchIP(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("next compilation did not see the replacement ASN file")
	}
}

func TestReviewASNCompilePinsOpenError(t *testing.T) {
	fsys := &reviewASNVersionsFS{versions: []fstest.MapFS{{}, reviewASNVersion("192.0.2.0/25,64500\n192.0.2.128/25,64501\n", 1)}}
	geo := NewGeoData(GeoFiles{FS: fsys, ASN: "asn.csv"})
	m, err := (Compiler{GeoData: geo}).Compile([]string{"asn:64500", "asn:64501"})
	if err == nil {
		t.Fatal("missing first file was not reported")
	}
	if m != nil && m.Len() != 0 {
		t.Errorf("one compilation accepted %d rules after its file initially failed to open", m.Len())
	}
	if fsys.opens != 1 {
		t.Errorf("opened ASN file %d times in one compile; want 1", fsys.opens)
	}
}

func TestReviewASNMixedIPv4EndpointForms(t *testing.T) {
	for _, record := range []string{
		"192.0.2.1,::ffff:192.0.2.3,64500\n",
		"::ffff:192.0.2.1,192.0.2.3,64500\n",
	} {
		table, err := ReadASN(strings.NewReader(record), GeoLimits{})
		if err != nil {
			t.Errorf("equivalent IPv4 endpoint forms rejected: %v", err)
			continue
		}
		for _, text := range []string{"192.0.2.1", "::ffff:192.0.2.2", "192.0.2.3"} {
			if asn, ok := table.Lookup(netip.MustParseAddr(text)); !ok || asn != 64500 {
				t.Errorf("Lookup(%s) = %d, %v; want 64500, true", text, asn, ok)
			}
		}
		if _, ok := table.Lookup(netip.MustParseAddr("192.0.2.4")); ok {
			t.Error("range extended beyond its endpoint")
		}
	}
}

// Exercise only well-formed, bounded IPv4 ranges in both accepted spellings.
func FuzzReviewASNRangeForms(f *testing.F) {
	f.Add(uint8(1), uint8(2), uint8(1))
	f.Add(uint8(0), uint8(255), uint8(2))
	f.Add(uint8(255), uint8(0), uint8(3))
	f.Fuzz(func(t *testing.T, first, width, forms uint8) {
		lo, hi := int(first), min(int(first)+int(width), 255)
		from := netip.AddrFrom4([4]byte{192, 0, 2, byte(lo)})
		to := netip.AddrFrom4([4]byte{192, 0, 2, byte(hi)})
		mapped := func(a netip.Addr, yes bool) string {
			if yes {
				return netip.AddrFrom16(a.As16()).String()
			}
			return a.String()
		}
		record := fmt.Sprintf("%s,%s,64500\n", mapped(from, forms&1 != 0), mapped(to, forms&2 != 0))
		table, err := ReadASN(strings.NewReader(record), GeoLimits{})
		if err != nil {
			t.Fatal(err)
		}
		prefixes := table.Prefixes(64500)
		for _, q := range []netip.Addr{from, to, from.Prev(), to.Next()} {
			want := q.IsValid() && !q.Less(from) && !to.Less(q)
			asn, ok := table.Lookup(q)
			if ok != want || ok && asn != 64500 {
				t.Fatalf("Lookup(%v) = %d, %v; want match %v", q, asn, ok, want)
			}
			covered := false
			for _, p := range prefixes {
				covered = covered || p.Contains(q)
			}
			if covered != want {
				t.Fatalf("Prefixes disagree for %v", q)
			}
		}
	})
}

func BenchmarkReviewASNCompile32(b *testing.B) {
	var data strings.Builder
	rules := make([]string, 32)
	for i := range rules {
		_, _ = fmt.Fprintf(&data, "192.0.2.%d/32,%d\n", i, 64500+i)
		rules[i] = fmt.Sprintf("asn:%d", 64500+i)
	}
	fsys := &reviewASNVersionsFS{versions: []fstest.MapFS{reviewASNVersion(data.String(), 1)}}
	c := Compiler{GeoData: NewGeoData(GeoFiles{FS: fsys, ASN: "asn.csv"})}
	if _, err := c.Compile(rules); err != nil {
		b.Fatal(err)
	}
	fsys.opens = 0
	b.ReportAllocs()
	for b.Loop() {
		if _, err := c.Compile(rules); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(fsys.opens)/float64(b.N), "opens/op")
}

func TestReviewASNCompileKeepsConfiguration(t *testing.T) {
	oldFiles := reviewASNVersion("192.0.2.0/25,64500\n", 1)
	oldFiles["site.dat"] = &fstest.MapFile{Data: encodeDat(datEntry{code: "A", domains: []Domain{{Type: DomainFull, Value: "old.example"}}})}
	// The two fs.FS bundles deliberately have the same filename, size and
	// timestamp, so only the configuration generation distinguishes them.
	nextFiles := reviewASNVersion("192.0.2.0/26,64500\n", 1)
	var geo *GeoData
	changed := false
	oldFS := openFunc(func(name string) (fs.File, error) {
		file, err := oldFiles.Open(name)
		if name == "site.dat" && !changed {
			changed = true
			geo.SetFiles(GeoFiles{FS: nextFiles, ASN: "asn.csv"})
			if _, loadErr := geo.ASN(); loadErr != nil {
				t.Fatal(loadErr)
			}
		}
		return file, err
	})
	geo = NewGeoData(GeoFiles{FS: oldFS, Site: "site.dat", ASN: "asn.csv"})
	m, err := (Compiler{GeoData: geo}).Compile([]string{"geosite:a", "asn:64500"})
	if err != nil {
		t.Fatal(err)
	}
	if !m.MatchDomain("old.example") || !m.MatchIP(netip.MustParseAddr("192.0.2.100")) {
		t.Fatal("compilation mixed ASN data from a later configuration into its captured view")
	}
	if !m.Stale() {
		t.Fatal("captured configuration should be stale after SetFiles")
	}
}
