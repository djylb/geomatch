package geomatch

import (
	"fmt"
	"net/netip"
	"slices"
)

// CountryTable maps addresses to uppercase country codes. Only lists
// named by two ASCII letters qualify, without checking ISO assignments.
// Inverse lists describe exclusions, so they make no country claims.
// The table is immutable and safe for concurrent use.
type CountryTable struct {
	ipBoundaries
	codes []string
}

// Countries builds and shares a CountryTable for the current version of
// GeoFiles.IP. Call it again after replacement. Earlier tables stay valid.
// An unset file gives ErrNoGeoData, a missing or malformed one ErrGeoData.
func (g *GeoData) Countries() (*CountryTable, error) {
	k, o, err := g.named("", kindIP)
	if err != nil {
		return nil, prefixed(withClass(err, ErrGeoData))
	}
	defer func() { _ = o.handle.Close() }()
	f := o.file
	f.countryMu.Lock()
	defer f.countryMu.Unlock()
	if f.countries == nil {
		t, err := o.buildCountries(k.name)
		if err != nil {
			return nil, prefixed(withClass(err, ErrGeoData))
		}
		f.countries = t
	}
	return f.countries, nil
}

const countryLengths = 129 // IPv6 prefix lengths including zero

// Rank by decreasing prefix length, then ascending code. Each rank
// must have disjoint ranges for the boundary sweep, even if the file
// repeats a prefix.
func (o openedFile) buildCountries(name string) (*CountryTable, error) {
	t := new(CountryTable)
	var n int32 // at most 26*26
	for code := range o.file.index {
		if len(code) == 2 && code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z' {
			t.codes = append(t.codes, code)
			n++
		}
	}
	slices.Sort(t.codes)
	sets := make([]*ipSet, countryLengths*n)
	var n4, n6 int
	for i := range n {
		code := t.codes[i]
		rec, err := o.file.read(o.handle, name, code)
		if err != nil {
			return nil, err
		}
		var groups [countryLengths]ipSetBuilder
		inverse, err := decodeGeoIP(rec, func(p netip.Prefix) {
			p = normalPrefix(p)
			groups[p.Bits()].addPrefix(p)
		})
		if err != nil {
			return nil, fmt.Errorf("%w: %s in %s", err, code, name)
		}
		if inverse {
			continue
		}
		for bits := range int32(countryLengths) {
			b := &groups[bits]
			if len(b.v4)+len(b.v6) == 0 {
				continue
			}
			set := b.build()
			rank := (countryLengths-1-bits)*n + i
			sets[rank] = set
			n4 += len(set.v4)
			n6 += len(set.v6)
		}
	}
	// Reserve both event arrays once before the sweep.
	t.v4 = make([]boundary[uint32], 0, 2*n4)
	t.v6 = make([]boundary[u128], 0, 2*n6)
	for rank := range countryLengths * n {
		if set := sets[rank]; set != nil {
			t.add(set.v4, set.v6, rank, false)
		}
	}
	t.finish(countryLengths * n)
	return t, nil
}

// Lookup returns the code of the longest matching prefix, breaking ties
// alphabetically. It ignores zones and treats mapped addresses as IPv4.
// Invalid addresses, misses and nil tables return "", false.
func (t *CountryTable) Lookup(addr netip.Addr) (string, bool) {
	if t == nil || len(t.codes) == 0 {
		return "", false
	}
	n := len(t.codes)
	fallback := countryLengths * n
	rank := t.lookup(addr, fallback)
	if rank == fallback {
		return "", false
	}
	return t.codes[rank%n], true
}
