package geomatch

import (
	"math"
	"math/bits"
	"strings"
)

// Flags of the names in a domainTable.
const (
	nameExact = 1 << iota // the name itself matches (full:, domain:, *name)
	nameSub               // its subdomains match (domain:, *name, *.name)
)

// rollPrime is the multiplier of the rolling hash, which runs from the end of
// a name so that one pass over a host yields the hash of every suffix.
const rollPrime = 0x100000001b3

// rollHash returns the rolling hash of s, as domainTable.match computes it.
func rollHash(s string) uint64 {
	var h uint64
	for i := len(s) - 1; i >= 0; i-- {
		h = h*rollPrime + uint64(s[i])
	}
	return h
}

// domainTable is an open-addressing hash table of domain names keyed by
// their rolling hash. Names are stored back to back in one buffer, so the
// table takes a few bytes per name beyond the names themselves.
type domainTable struct {
	next    *domainTable
	slots   []uint32 // hash tag and one-based offset, zero for an empty slot
	data    string   // records of length, flags and name
	tagMask uint32
	sub     bool
}

// newDomainTable builds a table of names, each with its flags.
func newDomainTable(names map[string]uint8) *domainTable {
	// Even a maximum-length record must fit its offset, including the
	// one-based slot encoding. Split exceptionally large sets into pages.
	const perPage = min(math.MaxUint32, math.MaxInt) / (2 + maxDomainLen)
	return domainPages(names, perPage)
}

func domainPages(names map[string]uint8, perPage int) *domainTable {
	if len(names) <= perPage {
		return packDomains(names)
	}
	var first *domainTable
	page := make(map[string]uint8)
	flush := func() {
		if t := packDomains(page); t != nil {
			t.next = first
			first = t
		}
		clear(page)
	}
	for name, f := range names {
		page[name] = f
		if len(page) == perPage {
			flush()
		}
	}
	flush()
	return first
}

func packDomains(names map[string]uint8) *domainTable {
	if len(names) == 0 {
		return nil
	}
	n := 0
	for name := range names {
		if len(name) <= maxDomainLen {
			n += 2 + len(name)
		}
	}
	// Scale the hash to the exact slot count. Rounding to a power of two
	// can double the index when a category grows by just one name.
	size := len(names) + (len(names)+1)/2
	t := &domainTable{slots: make([]uint32, size), tagMask: math.MaxUint32 << bits.Len(uint(n))}
	var data strings.Builder
	data.Grow(n)
	var offset uint32
	for name, f := range names {
		// An overlong name can never match a normalized query.
		nbytes := nonNeg(len(name))
		if nbytes > maxDomainLen {
			continue
		}
		i, tag := t.index(rollHash(name))
		for t.slots[i] != 0 {
			i = t.nextSlot(i)
		}
		t.slots[i] = tag | (offset + 1)
		length := byte(nbytes)
		offset += 2 + uint32(length)
		data.WriteByte(length)
		data.WriteByte(f)
		data.WriteString(name)
		t.sub = t.sub || f&nameSub != 0
	}
	t.data = data.String()
	return t
}

func (t *domainTable) entry(off int) (string, uint8) {
	return t.data[off+2 : off+2+int(t.data[off])], t.data[off+1]
}

// Unused offset bits hold a tag to reject collisions before reading
// the name. The tag can be empty for a large page. Always check the text.
func (t *domainTable) index(h uint64) (uint64, uint32) {
	h *= 0x9e3779b97f4a7c15
	return ((h >> 32) * nonNeg(len(t.slots))) >> 32, uint32(h&math.MaxUint32) & t.tagMask
}

func (t *domainTable) nextSlot(i uint64) uint64 {
	if i+1 == nonNeg(len(t.slots)) {
		return 0
	}
	return i + 1
}

// lookup returns the flags of name, whose rolling hash is h, or 0.
func (t *domainTable) lookup(h uint64, name string) uint8 {
	i, tag := t.index(h)
	for ; ; i = t.nextSlot(i) {
		slot := t.slots[i]
		if slot == 0 {
			return 0
		}
		if slot&t.tagMask != tag {
			continue
		}
		stored, flags := t.entry(int((slot &^ t.tagMask) - 1))
		if strings.EqualFold(stored, name) {
			return flags
		}
	}
}

// match reports whether host is a name with nameExact or a subdomain of a
// name with nameSub. It hashes the host once, from the end, looking up each
// suffix that follows a dot as it goes.
func (t *domainTable) match(host string) bool {
	for page := t; page != nil; page = page.next {
		if page.matchPage(host) {
			return true
		}
	}
	return false
}

func (t *domainTable) matchPage(host string) bool {
	var h uint64
	for i := len(host) - 1; i >= 0; i-- {
		c := foldByte(host[i])
		if c == '.' && t.sub && t.lookup(h, host[i+1:])&nameSub != 0 {
			return true
		}
		h = h*rollPrime + uint64(c)
	}
	return t.lookup(h, host)&nameExact != 0
}
