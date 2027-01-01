package geomatch

import (
	"bytes"
	"encoding/binary"
	"io"
	"maps"
	"math"
	"slices"
	"strconv"
)

// Subset copies selected records from one stream. Finish must succeed
// before publishing the destination. Codes are case insensitive.
type Subset struct {
	dst                            io.Writer
	keep, seen                     map[string]bool
	buf                            []byte
	left, index, record, remaining int64
	asn, first, copying            bool
}

// NewSubset selects GeoIP or GeoSite records by code, or AS number
// rows by decimal number when asn is true. ASN selection is row based,
// for disjoint ranges. The destination receives the original format.
func NewSubset(dst io.Writer, asn bool, codes []string, l GeoLimits) *Subset {
	l = l.defaults()
	s := &Subset{dst: dst, asn: asn, first: true, keep: map[string]bool{}, seen: map[string]bool{}, left: l.MaxFileBytes, index: l.MaxIndexBytes, record: l.MaxRecordBytes}
	for _, c := range codes {
		s.keep[upperASCII(c)] = true
	}
	return s
}

func (s *Subset) selectCode(c string) (bool, error) {
	if c == "" {
		return false, nil
	}
	if !s.seen[c] {
		s.index -= int64(len(c)) + 64
		if s.index < 0 {
			return false, errGeoLimit
		}
		s.seen[c] = true
	} else if !s.asn {
		return false, nil
	}
	return s.keep[c], nil
}

// Write consumes a chunk. Only a record prefix through its code or
// one bounded CSV line is retained between calls.
func (s *Subset) Write(p []byte) (int, error) {
	if int64(len(p)) > s.left {
		return 0, errGeoLimit
	}
	n := len(p)
	s.left -= int64(n)
	for len(p) > 0 {
		if s.asn {
			i := bytes.IndexByte(p, '\n')
			if i < 0 {
				i = len(p)
			}
			if len(s.buf)+i >= maxASNLine {
				return 0, errGeoLimit
			}
			s.buf = append(s.buf, p[:i]...)
			p = p[i:]
			if len(p) > 0 {
				if err := s.line(); err != nil {
					return 0, err
				}
				p = p[1:]
			}
			continue
		}
		if s.remaining > 0 {
			k := min(int64(len(p)), s.remaining)
			if s.copying {
				if _, err := s.dst.Write(p[:k]); err != nil {
					return 0, err
				}
			}
			s.remaining -= k
			p = p[k:]
			continue
		}
		// Read a bounded prefix before retrying an incomplete field.
		k := min(len(p), max(32, len(s.buf)))
		old := len(s.buf)
		s.buf = append(s.buf, p[:k]...)
		used, err := s.prefix()
		if err != nil {
			return 0, err
		}
		if used == 0 {
			p = p[k:]
			continue
		}
		s.buf = s.buf[:0]
		p = p[used-old:]
	}
	return n, nil
}

// prefix finds the first code, matching indexDat even when it is not
// the first field. Zero means more input is needed.
func (s *Subset) prefix() (int, error) {
	tag, n := binary.Uvarint(s.buf)
	if n == 0 {
		return 0, nil
	}
	if n < 0 || tag>>3 == 0 || tag>>3 >= 1<<29 {
		return 0, errProto
	}
	if tag != 10 {
		if tag>>3 == 1 {
			return 0, errProto
		}
		r := protoReader{b: s.buf[n:]}
		if tag&7 == wireBytes {
			size, k := binary.Uvarint(r.b)
			if k == 0 {
				return 0, nil
			}
			if k < 0 || size > math.MaxInt64 || int64(size)-int64(len(s.buf)) > s.left {
				return 0, errProto
			}
			s.remaining = int64(size)
			s.copying = false
			return n + k, nil
		}
		r.skip(int(tag & 7))
		if r.err != nil && len(r.b) < 10 && tag&7 <= 5 && (tag&7 == 0 || tag&7 == 1 || tag&7 == 5) {
			return 0, nil
		}
		return len(s.buf) - len(r.b), r.err
	}
	length, k := binary.Uvarint(s.buf[n:])
	if k == 0 {
		return 0, nil
	}
	if k < 0 || length > math.MaxInt64 || int64(length) > s.record {
		return 0, errGeoLimit
	}
	size := int64(length)
	h := n + k
	b := s.buf[h:][:min(int64(len(s.buf)-h), size)]
	r := protoReader{b: b}
	for {
		num, typ, ok := r.next()
		if !ok {
			if int64(len(b)) < size {
				return 0, nil
			}
			// A complete record without a code cannot be selected.
			return h + len(b), r.err
		}
		if num != 1 {
			r.skip(typ)
			continue
		}
		if typ != wireBytes {
			return 0, errProto
		}
		c := r.bytes()
		if r.err != nil {
			if int64(len(b)) < size {
				return 0, nil
			}
			return 0, errProto
		}
		used := h + len(b) - len(r.b)
		take, err := s.selectCode(upperASCII(string(c)))
		if err != nil {
			return 0, err
		}
		s.remaining = size - int64(used-h)
		s.copying = take
		if take {
			_, err = s.dst.Write(s.buf[:used])
		}
		return used, err
	}
}

func (s *Subset) line() error {
	line := bytes.TrimSuffix(s.buf, []byte{'\r'})
	s.buf = s.buf[:0]
	b, _, ok, err := parseASNLine(line)
	first := s.first
	s.first = false
	if err != nil && first && !startsWithAddr(line) {
		return nil
	}
	if err != nil || !ok {
		return err
	}
	take, err := s.selectCode(strconv.FormatUint(uint64(b.asn), 10))
	if err == nil && take {
		_, err = s.dst.Write(append(line, '\n'))
	}
	return err
}

// Finish checks the end of the stream and returns all category names.
func (s *Subset) Finish() ([]string, error) {
	if s.asn && len(s.buf) > 0 {
		if err := s.line(); err != nil {
			return nil, err
		}
	}
	if len(s.buf) > 0 || s.remaining != 0 {
		return nil, io.ErrUnexpectedEOF
	}
	return slices.Sorted(maps.Keys(s.seen)), nil
}
