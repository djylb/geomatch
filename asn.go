package geomatch

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// maxASNLine bounds one line of an AS number file.
const maxASNLine = 4096

// ASNTable maps IP addresses to the AS numbers that originate them, read
// from a text file of address blocks: one block per line, as a prefix
// ("192.0.2.0/24,64500") or as the first and last address of a range
// ("192.0.2.0,192.0.2.255,64500"), followed by the AS number, with or
// without an "AS" prefix. Fields are separated by commas or tabs and may
// be double-quoted (a quoted field may hold commas). The field after the AS
// number, when present, is the AS name (Name): the first non-empty name of
// a number in the file wins. Further fields are ignored, as are empty lines, lines starting with '#' and a first line
// that does not start with an address (a header). AS number 0, which such
// files use for unrouted space, maps to nothing. A block nested in another
// wins inside it, so the most specific block decides, and of identical
// blocks the last; blocks that overlap without nesting are an error. A
// block is IPv4 when both its ends are IPv4 or IPv4-mapped IPv6 addresses;
// an IPv6 block spanning mapped and other addresses stays IPv6, and Lookup
// of a mapped address finds only IPv4 blocks.
//
// An ASNTable does not change once read; its methods are safe for
// concurrent use and Lookup does not allocate.
type ASNTable struct {
	v4 []asnSpan4
	v6 []asnSpan6
	// names maps AS numbers to the names the file gives them.
	names map[uint32]string
	// index maps AS numbers to their spans, built by spansOf.
	indexOnce sync.Once
	index     map[uint32]*asnSpans
}

type asnSpan4 struct{ lo, hi, asn uint32 }

type asnSpan6 struct {
	lo, hi [2]uint64
	asn    uint32
}

// ReadASN reads an ASNTable from r (see ASNTable for the format), reading
// at most limits.MaxFileBytes; zero limits use the defaults.
func ReadASN(r io.Reader, limits GeoLimits) (*ASNTable, error) {
	limits = limits.defaults()
	lr := &io.LimitedReader{R: r, N: limits.MaxFileBytes + 1}
	sc := bufio.NewScanner(lr)
	sc.Buffer(make([]byte, 0, 512), maxASNLine)
	var blocks []asnBlock
	names := map[uint32]string{}
	for line := 1; sc.Scan(); line++ {
		b, name, ok, err := parseASNLine(sc.Bytes())
		if err != nil && line == 1 && !startsWithAddr(sc.Bytes()) {
			continue // a header row
		}
		if err != nil && lr.N <= 0 {
			break // a line cut by the size limit
		}
		if err != nil {
			return nil, fmt.Errorf("%w: AS number file line %d: %w", ErrGeoData, line, err)
		}
		if ok {
			blocks = append(blocks, b)
			if _, seen := names[b.asn]; !seen && name != "" {
				names[b.asn] = name
			}
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("%w: AS number file line longer than %d bytes", errGeoLimit, maxASNLine)
		}
		return nil, fmt.Errorf("%w: %w", ErrGeoData, err)
	}
	if lr.N <= 0 {
		return nil, fmt.Errorf("%w: AS number file larger than %d bytes", errGeoLimit, limits.MaxFileBytes)
	}
	t := ASNTable{names: names}
	v4, err := flattenASN(blocks, true)
	if err != nil {
		return nil, err
	}
	for _, s := range v4 {
		t.v4 = append(t.v4, asnSpan4{lo: v4Uint(s.lo), hi: v4Uint(s.hi), asn: s.asn})
	}
	v6, err := flattenASN(blocks, false)
	if err != nil {
		return nil, err
	}
	for _, s := range v6 {
		t.v6 = append(t.v6, asnSpan6{lo: v6Uint(s.lo), hi: v6Uint(s.hi), asn: s.asn})
	}
	return &t, nil
}

// Lookup returns the AS number of the most specific block holding addr;
// false when none does. An IPv4-mapped IPv6 address is looked up as IPv4.
func (t *ASNTable) Lookup(addr netip.Addr) (uint32, bool) {
	if t == nil || !addr.IsValid() {
		return 0, false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		a := v4Uint(addr)
		i, _ := slices.BinarySearchFunc(t.v4, a, func(s asnSpan4, a uint32) int { return cmp.Compare(s.hi, a) })
		if i < len(t.v4) && t.v4[i].lo <= a {
			return t.v4[i].asn, true
		}
		return 0, false
	}
	a := v6Uint(addr)
	i, _ := slices.BinarySearchFunc(t.v6, a, func(s asnSpan6, a [2]uint64) int { return cmp6(s.hi, a) })
	if i < len(t.v6) && cmp6(t.v6[i].lo, a) <= 0 {
		return t.v6[i].asn, true
	}
	return 0, false
}

// Name returns the name the file gives AS number asn ("" when none).
func (t *ASNTable) Name(asn uint32) string {
	if t == nil {
		return ""
	}
	return t.names[asn]
}

// Len returns the number of disjoint address ranges of t that map to an
// AS number.
func (t *ASNTable) Len() int {
	if t == nil {
		return 0
	}
	return len(t.v4) + len(t.v6)
}

// ASNEntry is an address range and the AS number it maps to. Both First
// and Last are included in the range.
type ASNEntry struct {
	First, Last netip.Addr
	ASN         uint32
}

// Entries iterates the disjoint ranges counted by Len, IPv4 first and
// in ascending address order within each family. Nested and duplicate
// input blocks are resolved as in Lookup, and adjacent ranges with the
// same AS number are merged. An AS number may occur in multiple entries.
// A nil table yields no entries.
func (t *ASNTable) Entries() iter.Seq[ASNEntry] {
	return func(yield func(ASNEntry) bool) {
		if t == nil {
			return
		}
		for _, s := range t.v4 {
			first := addrOf(u128{lo: uint64(s.lo)}, 32)
			last := addrOf(u128{lo: uint64(s.hi)}, 32)
			if !yield(ASNEntry{First: first, Last: last, ASN: s.asn}) {
				return
			}
		}
		for _, s := range t.v6 {
			first := addrOf(u128{hi: s.lo[0], lo: s.lo[1]}, 128)
			last := addrOf(u128{hi: s.hi[0], lo: s.hi[1]}, 128)
			if !yield(ASNEntry{First: first, Last: last, ASN: s.asn}) {
				return
			}
		}
	}
}

// asnBlock is a block of a file: an address range and its AS number.
type asnBlock struct {
	lo, hi netip.Addr
	asn    uint32
}

// parseASNLine parses one line into its block and the AS name that follows
// the number ("" when none); false for a line without a block.
func parseASNLine(line []byte) (asnBlock, string, bool, error) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] == '#' {
		return asnBlock{}, "", false, nil
	}
	fields := splitASNLine(line)
	if len(fields) < 2 {
		return asnBlock{}, "", false, errors.New("want a block and an AS number")
	}
	var b asnBlock
	asnAt := 1
	if p, err := netip.ParsePrefix(fields[0]); err == nil {
		p = p.Masked()
		b.lo, b.hi = p.Addr(), lastAddr(p)
	} else {
		if len(fields) < 3 {
			return asnBlock{}, "", false, errors.New("want a prefix or a range")
		}
		lo, err1 := netip.ParseAddr(fields[0])
		hi, err2 := netip.ParseAddr(fields[1])
		if err := errors.Join(err1, err2); err != nil {
			return asnBlock{}, "", false, err
		}
		// A native and a mapped IPv4 endpoint still describe one IPv4
		// range. Preserve genuinely IPv6 ranges that span mapped space.
		if (lo.Is4() || lo.Is4In6()) && (hi.Is4() || hi.Is4In6()) {
			lo, hi = lo.Unmap(), hi.Unmap()
		}
		lo, hi = lo.WithZone(""), hi.WithZone("")
		if lo.Is4() != hi.Is4() || hi.Less(lo) {
			return asnBlock{}, "", false, errors.New("bad range")
		}
		b.lo, b.hi, asnAt = lo, hi, 2
	}
	asnField := fields[asnAt]
	if b.lo.Is4In6() && b.hi.Is4In6() {
		b.lo, b.hi = b.lo.Unmap(), b.hi.Unmap()
	}
	if len(asnField) > 2 && strings.EqualFold(asnField[:2], "AS") {
		asnField = asnField[2:]
	}
	n, err := strconv.ParseUint(asnField, 10, 32)
	if err != nil {
		return asnBlock{}, "", false, fmt.Errorf("bad AS number %q", asnField)
	}
	if n == 0 {
		return asnBlock{}, "", false, nil
	}
	b.asn = uint32(n)
	var name string
	if asnAt+1 < len(fields) {
		name = fields[asnAt+1]
	}
	return b, name, true, nil
}

// splitASNLine splits line at commas and tabs outside double quotes,
// keeping empty fields, and trims blanks and the quotes from each field
// ("" inside quotes is one quote).
func splitASNLine(line []byte) []string {
	if len(line) == 0 {
		return nil
	}
	var fields []string
	var f strings.Builder
	quoted := false
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case c == '"' && quoted && i+1 < len(line) && line[i+1] == '"':
			f.WriteByte('"')
			i++
		case c == '"':
			quoted = !quoted
		case (c == ',' || c == '\t') && !quoted:
			fields = append(fields, strings.TrimSpace(f.String()))
			f.Reset()
		default:
			f.WriteByte(c)
		}
	}
	return append(fields, strings.TrimSpace(f.String()))
}

// startsWithAddr reports whether line starts with an address or prefix.
func startsWithAddr(line []byte) bool {
	f := splitASNLine(bytes.TrimSpace(line))
	if len(f) == 0 {
		return false
	}
	if _, err := netip.ParsePrefix(f[0]); err == nil {
		return true
	}
	_, err := netip.ParseAddr(f[0])
	return err == nil
}

// lastAddr is the last address of the masked prefix p.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// flattenASN turns the blocks of one family into disjoint, ascending
// ranges, each with the AS number of the most specific block holding it.
func flattenASN(blocks []asnBlock, v4 bool) ([]asnBlock, error) {
	var bs []asnBlock
	for _, b := range blocks {
		if b.lo.Is4() == v4 {
			bs = append(bs, b)
		}
	}
	// Outer blocks first: ascending start, then descending end.
	slices.SortStableFunc(bs, func(a, b asnBlock) int {
		if c := a.lo.Compare(b.lo); c != 0 {
			return c
		}
		return b.hi.Compare(a.hi)
	})
	var out []asnBlock
	emit := func(lo, hi netip.Addr, asn uint32) {
		if n := len(out); n > 0 && out[n-1].asn == asn && out[n-1].hi.Next() == lo {
			out[n-1].hi = hi
			return
		}
		out = append(out, asnBlock{lo: lo, hi: hi, asn: asn})
	}
	var stack []asnBlock
	var cur netip.Addr // first address not yet emitted; invalid past the end
	// closeTop emits the rest of the innermost open block and closes it.
	closeTop := func() {
		t := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if cur.IsValid() && cur.Compare(t.hi) <= 0 {
			emit(cur, t.hi, t.asn)
			cur = t.hi.Next()
		}
	}
	for _, b := range bs {
		for len(stack) > 0 && stack[len(stack)-1].hi.Less(b.lo) {
			closeTop()
		}
		if len(stack) > 0 {
			t := stack[len(stack)-1]
			if t.hi.Less(b.hi) {
				return nil, fmt.Errorf("%w: AS number blocks %v-%v and %v-%v overlap", ErrGeoData, t.lo, t.hi, b.lo, b.hi)
			}
			if cur.IsValid() && cur.Less(b.lo) {
				emit(cur, b.lo.Prev(), t.asn)
			}
		}
		stack = append(stack, b)
		cur = b.lo
	}
	for len(stack) > 0 {
		closeTop()
	}
	return out, nil
}

func v4Uint(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func v6Uint(a netip.Addr) [2]uint64 {
	b := a.As16()
	return [2]uint64{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}
}

func cmp6(a, b [2]uint64) int {
	if c := cmp.Compare(a[0], b[0]); c != 0 {
		return c
	}
	return cmp.Compare(a[1], b[1])
}

// asnCache is the ASNTable read from a file, with the version read, and
// the address sets compiled from it for asn: rules, by AS number.
type asnCache struct {
	tab  *ASNTable
	info *fileVersion
	sets map[uint32]*geoIPSet
	key  fileKey
}

// asnRead pins the result, including an opening or parsing error, for every
// ASN rule of one compilation. The table is immutable and needs no open file.
type asnRead struct {
	cache  *asnCache
	source *source
	err    error
}

// ASN returns the ASNTable of the ASN file of g, read again when the file
// changed since the last call. Reading or replacing it counts in
// Generation as the other files do, and Check sees it change. It is
// ErrNoGeoData without an ASN file and an ErrGeoData when the file is
// missing or malformed.
func (g *GeoData) ASN() (*ASNTable, error) {
	if g == nil {
		return nil, prefixed(ErrNoGeoData)
	}
	c, _, err := g.asnTable(g.view())
	if err != nil {
		return nil, prefixed(err)
	}
	return c.tab, nil
}

// compiledASN returns the addresses that asn originates, per the ASN file
// of v, compiled once for each version of the file, and the file read, for
// Matcher.Stale: without a version if it could not be opened.
func (g *GeoData) compiledASN(v view, asn uint32) (*geoIPSet, *source, error) {
	c, src, err := g.asnTable(v)
	if err != nil {
		return nil, src, err
	}
	g.mu.Lock()
	s := c.sets[asn]
	g.mu.Unlock()
	if s != nil {
		return s, src, nil
	}
	set := c.tab.addrsOf(asn)
	if set.ranges() == 0 {
		return nil, src, fmt.Errorf("%w: AS%d", ErrCodeNotFound, asn)
	}
	s = &geoIPSet{set: set}
	g.mu.Lock()
	defer g.mu.Unlock()
	if old := c.sets[asn]; old != nil {
		return old, src, nil
	}
	if c.sets == nil {
		c.sets = make(map[uint32]*geoIPSet)
	}
	c.sets[asn] = s
	return s, src, nil
}

// asnSpans are the positions in v4 and v6 of the spans of one AS number.
type asnSpans struct{ v4, v6 []int32 }

// spansOf returns the spans of asn, from an index of t built once, so that
// compiling many asn: rules, or one for an AS number t lacks, does not scan
// the whole table each time.
func (t *ASNTable) spansOf(asn uint32) asnSpans {
	t.indexOnce.Do(func() {
		t.index = make(map[uint32]*asnSpans)
		at := func(n uint32) *asnSpans {
			s := t.index[n]
			if s == nil {
				s = &asnSpans{}
				t.index[n] = s
			}
			return s
		}
		for i, s := range t.v4 {
			at(s.asn).v4 = append(at(s.asn).v4, int32(i))
		}
		for i, s := range t.v6 {
			at(s.asn).v6 = append(at(s.asn).v6, int32(i))
		}
	})
	if s := t.index[asn]; s != nil {
		return *s
	}
	return asnSpans{}
}

// Prefixes returns the CIDR prefixes that cover exactly the addresses
// asn originates, IPv4 first, each family in address order, adjacent
// blocks merged; nil when t maps nothing to asn. It is the form a caller
// needs to hand an asn: rule to a matcher that does not read the file.
func (t *ASNTable) Prefixes(asn uint32) []netip.Prefix {
	if t == nil || asn == 0 {
		return nil
	}
	s := t.addrsOf(asn)
	var out []netip.Prefix
	for _, r := range s.v4 {
		var lo, hi [4]byte
		binary.BigEndian.PutUint32(lo[:], r.lo)
		binary.BigEndian.PutUint32(hi[:], r.hi)
		out = rangePrefixes(netip.AddrFrom4(lo), netip.AddrFrom4(hi), out)
	}
	for _, r := range s.v6 {
		out = rangePrefixes(addrOf(r.lo, 128), addrOf(r.hi, 128), out)
	}
	return out
}

// addrsOf returns the addresses of t that asn originates.
func (t *ASNTable) addrsOf(asn uint32) *ipSet {
	var b ipSetBuilder
	spans := t.spansOf(asn)
	for _, i := range spans.v4 {
		s := t.v4[i]
		var lo, hi [4]byte
		binary.BigEndian.PutUint32(lo[:], s.lo)
		binary.BigEndian.PutUint32(hi[:], s.hi)
		b.addRange(netip.AddrFrom4(lo), netip.AddrFrom4(hi))
	}
	for _, i := range spans.v6 {
		s := t.v6[i]
		b.addRange(addrFrom6(s.lo), addrFrom6(s.hi))
	}
	return b.build()
}

func addrFrom6(u [2]uint64) netip.Addr {
	var a [16]byte
	binary.BigEndian.PutUint64(a[:8], u[0])
	binary.BigEndian.PutUint64(a[8:], u[1])
	return netip.AddrFrom16(a)
}

// asnTable returns the cached table of the ASN file of v, read again when
// the file changed, and the file read as a source: nil without an ASN file,
// without a version when the file could not be opened.
func (g *GeoData) asnTable(v view) (*asnCache, *source, error) {
	if v.batch == nil {
		return g.readASNTable(v)
	}
	if v.batch.asn == nil {
		c, src, err := g.readASNTable(v)
		v.batch.asn = &asnRead{cache: c, source: src, err: err}
	}
	r := v.batch.asn
	return r.cache, r.source, r.err
}

func (g *GeoData) readASNTable(v view) (*asnCache, *source, error) {
	k := fileKey{name: v.cfg.ASN}
	if k.name == "" {
		return nil, nil, ErrNoGeoData
	}
	src := &source{fsys: v.cfg.FS, key: k}
	f, err := k.open(v.cfg.FS)
	if err != nil {
		g.mu.Lock()
		if v.cfgGen == g.cfgGen && len(g.missing) < maxMissing {
			if g.missing == nil {
				g.missing = make(map[fileKey]bool)
			}
			g.missing[k] = true
		}
		g.mu.Unlock()
		return nil, src, fmt.Errorf("%w: %w", ErrGeoData, err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, src, fmt.Errorf("%w: %w", ErrGeoData, err)
	}
	version := versionOf(fi)
	src.info = version
	if limit := v.cfg.Limits.defaults().MaxFileBytes; fi.Size() > limit {
		return nil, src, fmt.Errorf("%w: AS number file larger than %d bytes", errGeoLimit, limit)
	}
	g.mu.Lock()
	if c := g.asn; v.cfgGen == g.cfgGen && c != nil && c.key == k && sameVersion(c.info, version) {
		if g.tracked[k] == nil {
			// evicted from tracking by other files: Check follows it again
			if g.tracked == nil {
				g.tracked = make(map[fileKey]*fileVersion)
			}
			g.tracked[k] = version
		}
		g.mu.Unlock()
		return c, src, nil
	}
	g.mu.Unlock()
	tab, err := ReadASN(f, v.cfg.Limits)
	if err != nil {
		return nil, src, err
	}
	c := &asnCache{tab: tab, info: version, key: k}
	g.mu.Lock()
	defer g.mu.Unlock()
	if v.cfgGen != g.cfgGen {
		return c, src, nil
	}
	if g.tracked == nil {
		g.tracked = make(map[fileKey]*fileVersion)
	}
	if old := g.tracked[k]; g.missing[k] || old != nil && !sameVersion(version, old) {
		g.gen++
	}
	delete(g.missing, k)
	g.tracked[k] = version
	g.asn = c
	return c, src, nil
}
