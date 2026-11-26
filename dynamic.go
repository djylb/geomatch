package geomatch

import (
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
)

// IPSet is a set of IP prefixes that changes while it is used, such as the
// addresses that clients register at run time, and a MatcherSource of them
// for a Policy, Levels or Router, which see each change at their next query.
// The rules of its Matcher are the prefixes, as Find and Decide report them.
//
// Updates rebuild the immutable matcher once per batch. The zero IPSet is ready for use.
type IPSet struct {
	prefixes map[netip.Prefix]struct{}
	cur      atomic.Pointer[Matcher] // nil until the first change
	mu       sync.Mutex
}

// Add adds prefixes, and single addresses as prefixes of their full length,
// such as netip.PrefixFrom(addr, addr.BitLen()). Prefixes are masked, and
// IPv4-mapped ones are IPv4; invalid ones are ignored.
func (s *IPSet) Add(prefixes ...netip.Prefix) {
	s.change(prefixes, true)
}

// Remove removes prefixes as Add added them.
func (s *IPSet) Remove(prefixes ...netip.Prefix) {
	s.change(prefixes, false)
}

func (s *IPSet) change(prefixes []netip.Prefix, add bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.prefixes == nil {
		s.prefixes = make(map[netip.Prefix]struct{})
	}
	changed := false
	for _, p := range prefixes {
		if !p.IsValid() {
			continue
		}
		p = normalPrefix(p)
		if _, ok := s.prefixes[p]; ok == add {
			continue
		}
		if add {
			s.prefixes[p] = struct{}{}
		} else {
			delete(s.prefixes, p)
		}
		changed = true
	}
	if changed {
		s.rebuildLocked()
	}
}

// Prefixes returns the prefixes of the set, sorted.
func (s *IPSet) Prefixes() []netip.Prefix {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sortedLocked()
}

func (s *IPSet) sortedLocked() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(s.prefixes))
	for p := range s.prefixes {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return out
}

// Len returns the number of prefixes of the set.
func (s *IPSet) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.prefixes)
}

// Matcher returns a Matcher of the prefixes as they are now, built again
// on each change and taken without locking; it implements MatcherSource. A nil IPSet has none.
func (s *IPSet) Matcher() *Matcher {
	if s == nil {
		return nil
	}
	if m := s.cur.Load(); m != nil {
		return m
	}
	return matchNothing
}

func (s *IPSet) rebuildLocked() {
	b := newBuilder(nil)
	for _, p := range s.sortedLocked() {
		_ = b.add(Rule{Kind: RuleIP, Prefix: p}, nil) // never fails for a valid prefix
	}
	s.cur.Store(b.finish())
}
