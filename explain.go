package geomatch

import (
	"math/bits"
	"net/netip"
)

// explainIndex finds the first rule of a Matcher that matches a target
// without trying the rules one by one, for Find and Decide: CIDR prefixes,
// names and keywords, which large lists hold most of, are looked up, and
// only the rules of other kinds are tried in order, up to the best rule
// found. Compilation builds it before publication.
type explainIndex struct {
	prefixes             map[netip.Prefix][]int
	exact, sub           map[string][]int
	keywords             *literalIndex
	keywordRules, others []int
	lengths              [2][3]uint64
}

func newExplainIndex(probes []probe) *explainIndex {
	x := &explainIndex{prefixes: make(map[netip.Prefix][]int), exact: make(map[string][]int), sub: make(map[string][]int)}
	var ps []netip.Prefix
	var keywords []string
	for i := range probes {
		r := &probes[i].rule
		switch r.Kind {
		case RuleIP:
			ps = rulePrefixes(r, ps[:0])
			for _, p := range ps {
				x.prefixes[p] = append(x.prefixes[p], i)
				addLength(&x.lengths, p)
			}
		case RuleFull, RuleDomain, RuleSubdomain:
			flags := nameFlags(r.Kind)
			if flags&nameExact != 0 {
				x.exact[r.Value] = append(x.exact[r.Value], i)
			}
			if flags&nameSub != 0 {
				x.sub[r.Value] = append(x.sub[r.Value], i)
			}
		case RuleKeyword:
			keywords = append(keywords, r.Value)
			x.keywordRules = append(x.keywordRules, i)
		default:
			x.others = append(x.others, i)
		}
	}
	if len(keywords) > 0 {
		x.keywords = newLiteralIndex(keywords)
	}
	return x
}

// rulePrefixes appends the masked CIDR prefixes of a RuleIP to out.
func rulePrefixes(r *Rule, out []netip.Prefix) []netip.Prefix {
	if r.Last.IsValid() {
		return rangePrefixes(r.Prefix.Addr(), r.Last, out)
	}
	return append(out, r.Prefix.Masked())
}

// addLength records the length of p among lengths.
func addLength(lengths *[2][3]uint64, p netip.Prefix) {
	fam := 0
	if p.Addr().Is6() {
		fam = 1
	}
	lengths[fam][p.Bits()/64] |= 1 << (p.Bits() % 64)
}

// first returns the index of the first rule of probes that matches t as
// Matcher.Match does, or -1.
func (x *explainIndex) first(probes []probe, t target) int {
	return x.firstFor(probes, t, t.portOf(), false)
}

// firstFor returns the index of the first rule of probes that matches t,
// whose port is port, allow reading ports as Matcher.match does, or -1.
func (x *explainIndex) firstFor(probes []probe, t target, port int32, allow bool) int {
	best := -1
	// The first rule of a list that holds the port.
	firstOf := func(list []int) {
		for _, i := range list {
			if best >= 0 && i > best {
				return
			}
			if portsHold(probes[i].ports, port, allow) {
				best = i
				return
			}
		}
	}
	if ip := t.ip; ip.IsValid() {
		fam := 0
		if ip.Is6() {
			fam = 1
		}
		for w := range x.lengths[fam] {
			for set := x.lengths[fam][w]; set != 0; set &= set - 1 {
				n := w*64 + bits.TrailingZeros64(set)
				if p, err := ip.Prefix(n); err == nil {
					firstOf(x.prefixes[p])
				}
			}
		}
	}
	if host := t.host; host != "" {
		var lower [253]byte
		for i := range len(host) {
			lower[i] = foldByte(host[i])
		}
		name := lower[:len(host)]
		firstOf(x.exact[string(name)])
		for j := range name {
			if name[j] == '.' {
				firstOf(x.sub[string(name[j+1:])])
			}
		}
		if x.keywords != nil {
			x.keywords.scan(host, func(id int32, _ int) bool {
				if i := x.keywordRules[id]; (best < 0 || i < best) && portsHold(probes[i].ports, port, allow) {
					best = i
				}
				return false
			})
		}
	}
	for _, i := range x.others {
		if best >= 0 && i > best {
			break
		}
		if probes[i].matchFor(t, port, allow) {
			return i
		}
	}
	return best
}
