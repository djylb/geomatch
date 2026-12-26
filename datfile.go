package geomatch

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// datFile is the index of one version of a file and the entries compiled
// from it, which every Matcher compiled with the GeoData shares.
type datFile struct {
	countries *CountryTable
	countryMu sync.Mutex // serializes country builds for this version
	info      *fileVersion
	index     map[string]span      // by upper-case code
	kinds     map[string]recKind   // of the codes read so far
	ipSets    weakCache[geoIPSet]  // by code
	siteSets  weakCache[domainSet] // by code and attributes
	data      []byte               // the contents of a file without ReadAt
	mu        sync.Mutex
}

type span struct{ off, n int64 }

// read returns the raw record of code, read from handle, which was checked
// against, or produced, the index, so that a file replaced meanwhile cannot
// mix them up.
func (f *datFile) read(handle geoFile, name, code string) ([]byte, error) {
	if code == "" {
		return nil, errors.New("empty geodata code")
	}
	sp, ok := f.index[code]
	if !ok {
		return nil, fmt.Errorf("%w: %s in %s", ErrCodeNotFound, code, name)
	}
	rec := make([]byte, sp.n)
	if err := readFull(handle, rec, sp.off); err != nil {
		return nil, err
	}
	return rec, nil
}

// entryKind reports whether the entry for code of f, open as handle, is read
// as a geoip entry for a rule of kind, from the kind of the entry when f read
// it before, or else from its record, which it returns.
func (f *datFile) entryKind(handle geoFile, name, code string, kind int) (isIP bool, rec []byte, err error) {
	f.mu.Lock()
	k, known := f.kinds[code]
	f.mu.Unlock()
	if !known {
		if rec, err = f.read(handle, name, code); err != nil {
			return false, nil, err
		}
		k = recordKind(rec)
		f.mu.Lock()
		if f.kinds == nil {
			f.kinds = make(map[string]recKind)
		}
		f.kinds[code] = k
		f.mu.Unlock()
	}
	isIP, err = resolveKind(name, code, k, kind)
	return isIP, rec, err
}

// readEntry decodes the entry for code of f, open as handle, as a geoip
// entry or a geosite one, reading its record unless rec holds it.
func (f *datFile) readEntry(handle geoFile, name, code string, isIP bool, rec []byte, visit domainVisitor) (GeoIP, error) {
	if rec == nil {
		var err error
		if rec, err = f.read(handle, name, code); err != nil {
			return GeoIP{}, err
		}
	}
	return decodeRecord(name, code, rec, isIP, visit)
}

// readFull fills p from r at off. io.ReaderAt may report io.EOF along with
// the last bytes; only a short read is an error, as the file was indexed at
// a size it no longer has.
func readFull(r io.ReaderAt, p []byte, off int64) error {
	n, err := r.ReadAt(p, off)
	switch {
	case n == len(p):
		return nil
	case err == nil || err == io.EOF:
		return withClass(io.ErrUnexpectedEOF, ErrGeoData)
	default:
		return err
	}
}

// recKind is what a record holds: a geoip entry, or a geosite one, which
// is known for certain unless the record has no entries.
type recKind struct {
	isIP, certain bool
}

// resolveKind decides how to read a record of kind k for a rule of kind:
// as a geoip entry or a geosite one, or not at all if the rule names the
// other kind.
func resolveKind(name, code string, k recKind, kind int) (isIP bool, err error) {
	switch {
	case kind == kindIP && k.certain && !k.isIP:
		return false, fmt.Errorf("%s in %s is a geosite entry", code, name)
	case kind == kindSite && k.certain && k.isIP:
		return false, fmt.Errorf("%s in %s is a geoip entry", code, name)
	case kind == kindAny:
		return k.isIP, nil
	default:
		return kind == kindIP, nil
	}
}

type domainVisitor func(Domain, *hostRegexp)

func decodeRecord(name, code string, rec []byte, isIP bool, visit domainVisitor) (geo GeoIP, err error) {
	if isIP {
		geo.Inverse, err = decodeGeoIP(rec, func(p netip.Prefix) { geo.Prefixes = append(geo.Prefixes, p) })
	} else {
		err = decodeGeoSite(rec, visit)
	}
	if err != nil {
		return GeoIP{}, fmt.Errorf("%w: %s in %s", err, code, name)
	}
	return geo, nil
}

// geoFile is an open geodata file.
type geoFile interface {
	io.ReaderAt
	io.Closer
}

type nopCloser struct{ *bytes.Reader }

func (nopCloser) Close() error { return nil }

// fileVersion freezes metadata from a file handle. Custom FileInfo methods
// run outside the registry lock. Native stats also carry OS identity.
type fileVersion struct {
	mod  time.Time
	stat fs.FileInfo
	size int64
}

func versionOf(fi fs.FileInfo) *fileVersion {
	return &fileVersion{stat: fi, size: fi.Size(), mod: fi.ModTime()}
}

func sameVersion(a, b *fileVersion) bool {
	return a.size == b.size && a.mod.Equal(b.mod) && (!os.SameFile(a.stat, a.stat) || os.SameFile(a.stat, b.stat))
}

// indexDat indexes a GeoIPList or GeoSiteList: a sequence of field 1
// messages, each holding its code in field 1. Other fields are skipped, and
// the first of several entries with one code wins. It reads the
// start of every entry, and the whole entry only when its code is not there.
func indexDat(r io.ReaderAt, size int64, limits GeoLimits) (map[string]span, error) {
	limits = limits.defaults()
	index := make(map[string]span)
	remaining := limits.MaxIndexBytes
	var buf [512]byte
	for off := int64(0); off < size; {
		num, typ, body, end, err := fileField(r, off, size, buf[:])
		if err != nil {
			return nil, err
		}
		if num == 1 {
			if typ != wireBytes {
				return nil, errProto
			}
			if end-body > min(limits.MaxRecordBytes, int64(math.MaxInt)) {
				return nil, fmt.Errorf("%w: geodata record size %d", errGeoLimit, end-body)
			}
			for pos := body; pos < end; {
				n, t, start, next, err := fileField(r, pos, end, buf[:])
				if err != nil {
					return nil, err
				}
				if n == 1 {
					if t != wireBytes {
						return nil, errProto
					}
					length := next - start
					if length > limits.MaxIndexBytes {
						return nil, fmt.Errorf("%w: geodata code index", errGeoLimit)
					}
					code := make([]byte, length)
					if err := readFull(r, code, start); err != nil {
						return nil, err
					}
					if key := upperASCII(string(code)); key != "" {
						if _, ok := index[key]; !ok {
							if length > remaining-64 {
								return nil, fmt.Errorf("%w: geodata code index", errGeoLimit)
							}
							index[key] = span{body, end - body}
							remaining -= length + 64
						}
					}
					break
				}
				pos = next
			}
		}
		off = end
	}
	return index, nil
}

// fileField locates a field without reading its length-delimited payload.
func fileField(r io.ReaderAt, off, end int64, buf []byte) (num uint64, typ int, body, next int64, err error) {
	head := buf[:min(end-off, int64(len(buf)))]
	if err = readFull(r, head, off); err != nil {
		return
	}
	p := protoReader{b: head}
	num, typ, _ = p.next()
	var size uint64
	if typ == wireBytes {
		size = p.varint()
	} else {
		p.skip(typ)
	}
	body = off + int64(len(head)-len(p.b))
	if p.err != nil || size > math.MaxInt64 || int64(size) > end-body {
		err = fmt.Errorf("%w: invalid field header or length at byte %d", errProto, off)
		return
	}
	next = body + int64(size)
	return
}

// decodeGeoIP decodes a GeoIP message: code (1), CIDRs (2) and reverse_match
// (3). Each CIDR holds the address bytes (1) and the prefix length (2);
// malformed CIDRs invalidate the record.
func decodeGeoIP(rec []byte, visit func(netip.Prefix)) (bool, error) {
	var inverse bool
	r := protoReader{b: rec}
	for {
		num, typ, ok := r.next()
		if !ok {
			break
		}
		switch {
		case num == 2 && typ == wireBytes:
			if p, ok := decodeCIDR(r.bytes()); ok {
				visit(p)
			} else {
				return false, errProto
			}
		case num == 3 && typ == wireVarint:
			inverse = r.varint() != 0
		case num == 2 || num == 3 || num == 1 && typ != wireBytes:
			return false, errProto
		default:
			r.skip(typ)
		}
	}
	return inverse, r.err
}

func decodeCIDR(msg []byte) (netip.Prefix, bool) {
	var ip []byte
	var bits uint64
	r := protoReader{b: msg}
	for {
		num, typ, ok := r.next()
		if !ok {
			break
		}
		switch {
		case num == 1 && typ == wireBytes:
			ip = r.bytes()
		case num == 2 && typ == wireVarint:
			bits = r.varint()
		case num == 1 || num == 2:
			return netip.Prefix{}, false
		default:
			r.skip(typ)
		}
	}
	addr, ok := netip.AddrFromSlice(ip)
	if r.err != nil || !ok || bits > nonNeg(addr.BitLen()) {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, int(bits)).Masked(), true
}

// decodeGeoSite decodes a GeoSite message: code (1) and domains (2). Each
// domain holds its type (1), value (2) and attributes (3), whose key is
// field 1. A malformed domain invalidates the record.
func decodeGeoSite(rec []byte, visit domainVisitor) error {
	r := protoReader{b: rec}
	for {
		num, typ, ok := r.next()
		if !ok {
			return r.err
		}
		if (num == 1 || num == 2) && typ != wireBytes {
			return errProto
		}
		if num != 2 {
			r.skip(typ)
			continue
		}
		d, valid := decodeDomain(r.bytes())
		if !valid {
			return errProto
		}
		var re *hostRegexp
		if d.Type == DomainRegexp {
			var err error
			re, err = parseHostRegexp(d.Value, true)
			if err != nil {
				return withClass(err, ErrGeoData)
			}
		}
		if visit != nil {
			visit(d, re)
		}
	}
}

func decodeDomain(msg []byte) (Domain, bool) {
	var d Domain
	var value []byte
	r := protoReader{b: msg}
	for {
		num, typ, ok := r.next()
		if !ok {
			break
		}
		switch {
		case num == 1 && typ == wireVarint:
			t := r.varint()
			if t > uint64(DomainFull) {
				return Domain{}, false
			}
			d.Type = DomainType(t)
		case num == 2 && typ == wireBytes:
			value = r.bytes()
		case num == 3 && typ == wireBytes:
			key, ok, err := fieldBytes(r.bytes(), 1)
			if err != nil || !utf8.Valid(key) {
				return Domain{}, false
			}
			if ok && len(key) > 0 {
				d.Attrs = append(d.Attrs, lowerASCII(string(key)))
			}
		case num >= 1 && num <= 3:
			return Domain{}, false
		default:
			r.skip(typ)
		}
	}
	d.Value = strings.TrimSpace(string(value))
	if r.err != nil || !utf8.Valid(value) || d.Value == "" {
		return Domain{}, false
	}
	var err error
	switch d.Type {
	case DomainRoot, DomainFull:
		d.Value, err = domainValue(d.Value)
	case DomainKeyword:
		d.Value, err = keywordValue(d.Value)
	case DomainRegexp:
	}
	if err != nil {
		return Domain{}, false
	}
	return d, true
}

// recordKind tells which format a record has: geoip if it has reverse_match
// (field 3) or its first entry in field 2 is a CIDR, starting with its
// address bytes, rather than a domain, starting with its type (a varint) or,
// when the type is zero and omitted, its value in field 2. A record without
// entries is taken for geoip, where it can match through !, but uncertainly.
func recordKind(rec []byte) recKind {
	r := protoReader{b: rec}
	for {
		num, typ, ok := r.next()
		if !ok {
			return recKind{isIP: true}
		}
		switch {
		case num == 3 && typ == wireVarint:
			return recKind{isIP: true, certain: true}
		case num == 2 && typ == wireBytes:
			inner := protoReader{b: r.bytes()}
			for {
				n, t, found := inner.next()
				if !found {
					break
				}
				switch {
				case n == 1 && t == wireBytes || n == 2 && t == wireVarint:
					return recKind{isIP: true, certain: true}
				case n == 1 && t == wireVarint || n == 2 && t == wireBytes:
					return recKind{certain: true}
				}
				inner.skip(t)
			}
		default:
			r.skip(typ)
		}
	}
}

// privatePrefixes are the private and special-use ranges that the PRIVATE
// code stands for, used when no geoip file provides it.
