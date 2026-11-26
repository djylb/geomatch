package geomatch

import (
	"math/rand/v2"
	"net/netip"
	"testing"
)

func TestRangePrefixes(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	for range 2000 {
		var a, b netip.Addr
		if rng.IntN(2) == 0 {
			a = netip.AddrFrom4([4]byte{10, 0, byte(rng.IntN(4)), byte(rng.IntN(256))})
			b = netip.AddrFrom4([4]byte{10, 0, byte(rng.IntN(4)), byte(rng.IntN(256))})
		} else {
			a = netip.AddrFrom16([16]byte{0x20, 1, 15: byte(rng.IntN(256)), 14: byte(rng.IntN(2))})
			b = netip.AddrFrom16([16]byte{0x20, 1, 15: byte(rng.IntN(256)), 14: byte(rng.IntN(2))})
		}
		if b.Less(a) {
			a, b = b, a
		}
		ps := rangePrefixes(a, b, nil)
		if len(ps) > 2*a.BitLen() {
			t.Fatalf("%v-%v: %d prefixes", a, b, len(ps))
		}
		// Contiguous, in order, from a to b.
		next := a
		for _, p := range ps {
			if p.Addr() != next || p != p.Masked() {
				t.Fatalf("%v-%v: %v", a, b, ps)
			}
			last := lastAddr(p)
			next = last.Next()
			if last == b && p != ps[len(ps)-1] {
				t.Fatalf("%v-%v: %v", a, b, ps)
			}
		}
		if lastAddr(ps[len(ps)-1]) != b {
			t.Fatalf("%v-%v: %v", a, b, ps)
		}
	}
	for _, start := range []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
		whole := netip.PrefixFrom(start, 0)
		all := rangePrefixes(start, lastAddr(whole), nil)
		if len(all) != 1 || all[0] != whole {
			t.Errorf("whole %v = %v", whole, all)
		}
	}
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}
