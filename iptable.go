package geomatch

import (
	"cmp"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sort"
	"sync/atomic"
)

// IPTable is an immutable snapshot of Router.FindIP. Its zero value and a nil
// receiver both return the zero target and no prefixes. Each family has a
// sorted list of changes in the winning rule, including transitions back
// to the default.
type IPTable[T any] struct {
	fallback T
	rules    []Routed[T]
	ipBoundaries
}

type ipBoundaries struct {
	v4 []boundary[uint32]
	v6 []boundary[u128]
}

type boundary[K comparable] struct {
	start K
	rule  int32
}

// PublishIP builds a fresh table and atomically replaces current on success.
// Serialize updates to the sources and calls to PublishIP. Readers can keep
// using current.Load() throughout a rebuild.
func (r Router[T]) PublishIP(current *atomic.Pointer[IPTable[T]]) error {
	table, err := r.FlattenIP()
	if err != nil {
		return err
	}
	current.Store(table)
	return nil
}

// FlattenIP takes one Matcher per route and builds a table for queries
// without ports. Domain and port conditions cannot match such queries.
// Even one skipped rule rejects the entire build with ErrSkippedRules.
// ErrStaleGeoData means a source needs refreshing before retrying.
// After updating the sources, call PublishIP to replace a shared table.
func (r Router[T]) FlattenIP() (*IPTable[T], error) {
	t := &IPTable[T]{fallback: r.Default}
	sources := make([]*Matcher, len(r.Routes))
	seen := make(map[geoIPSet]bool)
	var sets []*geoIPSet
	var n4, n6 int
	var count int32
	for i := range r.Routes {
		m := r.Routes[i].matcher()
		if m == nil {
			continue
		}
		if m.incomplete {
			return nil, fmt.Errorf("%w (route %d)", ErrSkippedRules, i)
		}
		sources[i] = m
		for j := range m.probes {
			p := &m.probes[j]
			if len(p.ports) != 0 {
				continue
			}

			switch {
			case p.geo != nil:
				// Repeated use of a large category cannot change the winner.
				key := geoIPSet{set: p.geo.set, inverse: p.geo.inverse != p.rule.Negate}
				if seen[key] {
					continue
				}
				seen[key] = true
				n4 += 2 * len(key.set.v4)
				n6 += 2 * len(key.set.v6)
				if key.inverse {
					n4++
					n6++
				}
			case p.rule.Kind == RuleIP:
				if p.rule.Prefix.Addr().Is4() {
					n4 += 2
				} else {
					n6 += 2
				}
			default:
				continue
			}
			// The default uses the first index past the last rule.
			if count == math.MaxInt32 {
				return nil, fmt.Errorf("geomatch: too many address rules: %w", ErrLimit)
			}
			count++
			sets = append(sets, p.geo)
			t.rules = append(t.rules, Routed[T]{Target: r.Routes[i].Target, Index: i, Matched: true, Rule: RuleView{&p.rule}})
		}
	}
	// Reserve all event space once. The sweep reuses it for the table.
	t.v4 = make([]boundary[uint32], 0, n4)
	t.v6 = make([]boundary[u128], 0, n6)
	var single ipSetBuilder
	for id := range count {
		geo := sets[id]
		rule := t.rules[id].Rule.rule
		if geo != nil {
			t.add(geo.set.v4, geo.set.v6, id, geo.inverse != rule.Negate)
		} else {
			single.v4, single.v6 = single.v4[:0], single.v6[:0]
			single.addRule(rule)
			t.add(single.v4, single.v6, id, false)
		}
	}
	t.rules = tight(t.rules)
	t.finish(count)
	for i, m := range sources {
		if m.Stale() {
			return nil, fmt.Errorf("%w (route %d)", ErrStaleGeoData, i)
		}
	}
	return t, nil
}

// The ranges of a rule are disjoint. Toggle at each start and just past
// each end, with one extra toggle at zero for a complement.
func (t *ipBoundaries) add(v4 []range4, v6 []range6, id int32, inverse bool) {
	if inverse {
		t.v4 = append(t.v4, boundary[uint32]{0, id})
		t.v6 = append(t.v6, boundary[u128]{u128{}, id})
	}
	for _, r := range v4 {
		t.v4 = append(t.v4, boundary[uint32]{r.lo, id})
		if r.hi != ^uint32(0) {
			t.v4 = append(t.v4, boundary[uint32]{r.hi + 1, id})
		}
	}
	for _, r := range v6 {
		t.v6 = append(t.v6, boundary[u128]{r.lo, id})
		if next, ok := r.hi.addOne(); ok {
			t.v6 = append(t.v6, boundary[u128]{next, id})
		}
	}
}

func (t *ipBoundaries) finish(count int32) {
	t.v4 = sweep(t.v4, count, cmp.Compare[uint32])
	t.v6 = sweep(t.v6, count, u128.cmp)
}

// sweep maintains a tournament tree. Each leaf is its rule number
// while active and n otherwise. The root is the first active rule.
// Process ties together before writing the new winner in place.
func sweep[K comparable](events []boundary[K], n int32, compare func(K, K) int) []boundary[K] {
	if len(events) == 0 {
		return nil
	}
	slices.SortFunc(events, func(a, b boundary[K]) int { return compare(a.start, b.start) })
	tree := make([]int32, 2*int(n))
	for i := range tree {
		tree[i] = n
	}
	out := events[:0]
	prev := n
	for i, e := range events {
		j := int(n) + int(e.rule)
		if tree[j] == n {
			tree[j] = e.rule
		} else {
			tree[j] = n
		}
		for j > 1 {
			j /= 2
			tree[j] = min(tree[2*j], tree[2*j+1])
		}
		if i+1 < len(events) && events[i+1].start == e.start {
			continue
		}
		if tree[1] != prev {
			prev = tree[1]
			out = append(out, boundary[K]{e.start, prev})
		}
	}
	return tight(out)
}

// A full slice expression alone would retain the scratch space.
func tight[E any](s []E) []E {
	if len(s) == cap(s) {
		return s
	}
	out := make([]E, len(s))
	copy(out, s)
	return out
}

// FindIP reports the first matching route and rule, or the default.
func (t *IPTable[T]) FindIP(ip netip.Addr) Routed[T] {
	if t == nil {
		return Routed[T]{Index: -1}
	}
	id := t.lookup(ip, len(t.rules))
	if id < len(t.rules) {
		return t.rules[id]
	}
	return Routed[T]{Target: t.fallback, Index: -1}
}

func (t *ipBoundaries) lookup(ip netip.Addr, fallback int) int {
	ip = normalAddr(ip)
	id := fallback

	if ip.Is4() {
		v := v4Uint(ip)
		i := sort.Search(len(t.v4), func(i int) bool { return t.v4[i].start > v })
		if i > 0 {
			id = int(t.v4[i-1].rule)
		}
	} else if ip.Is6() {
		v := u128From(ip)
		i := sort.Search(len(t.v6), func(i int) bool { return t.v6[i].start.cmp(v) > 0 })
		if i > 0 {
			id = int(t.v6[i-1].rule)
		}
	}
	return id
}

// RouteIP returns the target of ip.
func (t *IPTable[T]) RouteIP(ip netip.Addr) T { return t.FindIP(ip).Target }

// Prefixes returns the minimal CIDR cover of the addresses whose winning
// rule passes keep. A nil keep selects every matched address. The default
// is always excluded. Treat mapped addresses as IPv4 before testing a prefix.
func (t *IPTable[T]) Prefixes(keep func(Routed[T]) bool) []netip.Prefix {
	if t == nil {
		return nil
	}
	selected := make([]bool, len(t.rules)+1)
	for i := range t.rules {
		selected[i] = keep == nil || keep(t.rules[i])
	}
	var out []netip.Prefix
	var first netip.Addr
	visit := func(start netip.Addr, id int32) {
		if selected[id] {
			if !first.IsValid() {
				first = start
			}
		} else if first.IsValid() {
			out = rangePrefixes(first, start.Prev(), out)
			first = netip.Addr{}
		}
	}
	for _, b := range t.v4 {
		visit(addrOf(u128{lo: uint64(b.start)}, 32), b.rule)
	}
	if first.IsValid() {
		out = rangePrefixes(first, addrOf(u128{lo: 0xffffffff}, 32), out)
		first = netip.Addr{}
	}
	for _, b := range t.v6 {
		visit(addrOf(b.start, 128), b.rule)
	}
	if first.IsValid() {
		out = rangePrefixes(first, addrOf(hostMask128(0), 128), out)
	}
	return out
}
