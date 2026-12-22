package geomatch

import (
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
	slots []int  // byte offset + 1, zero for an empty slot
	data  string // records of length, flags and name
	shift uint
	sub   bool
}

// newDomainTable builds a table of names, each with its flags.
func newDomainTable(names map[string]uint8) *domainTable {
	if len(names) == 0 {
		return nil
	}
	// Round up to a power of two at a load factor of at most 2/3.
	size := 1 << max(bits.Len(uint(len(names)+(len(names)-1)/2)), 3)
	t := &domainTable{slots: make([]int, size), shift: uint(64 - bits.TrailingZeros(uint(size)))}
	n := 0
	for name := range names {
		n += 2 + len(name)
	}
	var data strings.Builder
	data.Grow(n)
	for name, f := range names {
		i := t.index(rollHash(name))
		for t.slots[i] != 0 {
			i = (i + 1) & (nonNeg(size) - 1)
		}
		t.slots[i] = data.Len() + 1
		// Normalized DNS names fit in 253 bytes.
		data.WriteByte(byte(len(name) & 255))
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

func (t *domainTable) index(h uint64) uint64 {
	return (h * 0x9e3779b97f4a7c15) >> t.shift
}

// lookup returns the flags of name, whose rolling hash is h, or 0.
func (t *domainTable) lookup(h uint64, name string) uint8 {
	mask := nonNeg(len(t.slots)) - 1
	for i := t.index(h); ; i = (i + 1) & mask {
		slot := t.slots[i]
		if slot == 0 {
			return 0
		}
		stored, flags := t.entry(slot - 1)
		if strings.EqualFold(stored, name) {
			return flags
		}
	}
}

// match reports whether host is a name with nameExact or a subdomain of a
// name with nameSub. It hashes the host once, from the end, looking up each
// suffix that follows a dot as it goes.
func (t *domainTable) match(host string) bool {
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
