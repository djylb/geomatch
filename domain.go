package geomatch

import (
	"regexp/syntax"
	"slices"
	"strings"
)

// domainSet matches normalized host names: lowercase, without a trailing dot.
// After finish, keywords and the literals that regular expressions require
// are found in one pass over the host, and only the regular expressions whose
// literal occurs run.
type domainSet struct {
	names      map[string]uint8 // full: and suffix rules until finish
	table      *domainTable     // names after finish
	index      *literalIndex    // keywords, then the literals of litOwner
	keywords   []string
	regexps    []*hostRegexp
	lits       []string // the literal each regexp requires, or ""
	dotless    []string
	litOwner   []int // the regexp of each literal after the keywords
	free       []int // regexps without a literal
	dotlessAny bool
	active     bool // some rule was added
}

// addName adds a full: or suffix rule with nameExact and nameSub flags.
func (d *domainSet) addName(name string, flags uint8) {
	if d.names == nil {
		d.names = make(map[string]uint8)
	}
	d.names[name] |= flags
}

func (d *domainSet) addKeyword(keyword string) {
	d.keywords = append(d.keywords, keyword)
}

func (d *domainSet) addCompiledRegexp(re *hostRegexp) {
	d.regexps = append(d.regexps, re)
	d.lits = append(d.lits, re.literal)
}

// finish builds the name table and the literal index once every rule is
// added.
func (d *domainSet) finish() {
	if d.names != nil {
		d.table = newDomainTable(d.names)
		d.names = nil
	}
	lits := slices.Clone(d.keywords)
	d.litOwner, d.free = nil, nil
	for i, lit := range d.lits {
		if lit == "" {
			d.free = append(d.free, i)
			continue
		}
		lits = append(lits, lit)
		d.litOwner = append(d.litOwner, i)
	}
	d.index = nil
	if len(lits) > 0 {
		d.index = newLiteralIndex(lits)
	}
	d.active = d.table != nil || d.index != nil || len(d.free) > 0 || d.dotlessAny || len(d.dotless) > 0
}

// match reports whether host, which must be normalized, matches.
func (d *domainSet) match(host string) bool {
	if !d.active || host == "" {
		return false
	}
	if d.table != nil && d.table.match(host) {
		return true
	}
	if d.index != nil && d.matchIndexed(host, func(i int) bool { return d.regexps[i].MatchString(host) }) {
		return true
	}
	for _, i := range d.free {
		if d.regexps[i].MatchString(host) {
			return true
		}
	}
	if (d.dotlessAny || len(d.dotless) > 0) && !strings.Contains(host, ".") {
		if d.dotlessAny {
			return true
		}
		for _, k := range d.dotless {
			if containsFold(host, k) {
				return true
			}
		}
	}
	return false
}

// matchIndexed evaluates each candidate expression once. The mask covers
// small sets; larger indexes can check earlier text in the bounded host.
func (d *domainSet) matchIndexed(host string, matches func(int) bool) bool {
	var seen uint64
	return d.index.scan(host, func(id int32, end int) bool {
		if int(id) < len(d.keywords) {
			return true
		}
		i := d.litOwner[int(id)-len(d.keywords)]
		if i < 64 {
			bit := uint64(1) << i
			if seen&bit != 0 {
				return false
			}
			seen |= bit
		} else if containsFold(host[:end-1], d.lits[i]) {
			return false
		}
		return matches(i)
	})
}

// nameFlags returns the nameExact and nameSub flags of the names of full:,
// domain: and subdomain rules, or 0 for other kinds.
func nameFlags(k RuleKind) uint8 {
	switch k {
	case RuleFull:
		return nameExact
	case RuleDomain:
		return nameExact | nameSub
	case RuleSubdomain:
		return nameSub
	default:
		return 0
	}
}

// matchName reports whether host matches name with flags, as a domainTable
// matches it: as name itself with nameExact, or a subdomain with nameSub.
func matchName(host, name string, flags uint8) bool {
	return flags&nameExact != 0 && strings.EqualFold(host, name) || flags&nameSub != 0 && isSubdomain(host, name)
}

// isSubdomain reports whether host is a subdomain of domain.
func isSubdomain(host, domain string) bool {
	n := len(host) - len(domain)
	return n > 0 && host[n-1] == '.' && strings.EqualFold(host[n:], domain)
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func (d *domainSet) addDomain(dom Domain, re *hostRegexp) {
	switch dom.Type {
	case DomainFull:
		d.addName(dom.Value, nameExact)
	case DomainRoot:
		d.addName(dom.Value, nameExact|nameSub)
	case DomainKeyword:
		d.addKeyword(dom.Value)
	case DomainRegexp:
		d.addCompiledRegexp(re)
	}
}

// mergeDomainSets returns a set holding the rules of finished sets, which
// share their compiled regular expressions with it.
func mergeDomainSets(sets []*domainSet) *domainSet {
	m := &domainSet{}
	for _, s := range sets {
		if t := s.table; t != nil {
			for off := 0; off < len(t.data); {
				name, flags := t.entry(off)
				m.addName(name, flags)
				off += 2 + len(name)
			}
		}
		m.keywords = append(m.keywords, s.keywords...)
		m.regexps = append(m.regexps, s.regexps...)
		m.lits = append(m.lits, s.lits...)
		m.dotless = append(m.dotless, s.dotless...)
		m.dotlessAny = m.dotlessAny || s.dotlessAny
	}
	m.finish()
	return m
}

func foldByte(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

func containsFold(host, part string) bool {
	for i := 0; i+len(part) <= len(host); i++ {
		if strings.EqualFold(host[i:i+len(part)], part) {
			return true
		}
	}
	return false
}

// A hostRegexp runs the standard syntax program on folded ASCII bytes.
// Boolean matching needs neither capture histories nor ordered alternatives.
type hostRegexp struct {
	prog    *syntax.Prog
	literal string
}

func parseHostRegexp(pattern string, compile bool) (*hostRegexp, error) {
	tree, err := syntax.Parse(pattern, syntax.Perl|syntax.FoldCase)
	if err != nil || !compile {
		return nil, err
	}
	tree = tree.Simplify()
	prog, err := syntax.Compile(tree)
	if err != nil {
		return nil, err
	}
	return &hostRegexp{prog: prog, literal: requiredLiteral(tree)}, nil
}

// Two intrusive worklists, one per input boundary in flight. The stamp
// deduplicates instructions, including cycles of empty transitions. Normalized
// host names have at most 253 bytes, so every boundary has a nonzero byte stamp.
type regexpSlot struct {
	next [2]int
	seen [2]uint8
}

// Each stack frame supplies one page of work space. Large programs link
// pages by page number, with a skip link that clears its lowest set bit.
// All mutable state belongs to this call, including on the first query.
type regexpPage struct {
	prev, skip *regexpPage
	index      int
	slots      [256]regexpSlot
}

func (p *regexpPage) at(index int) *regexpPage {
	page := p
	for page.index > index {
		if page.skip != nil && page.skip.index >= index {
			page = page.skip
		} else {
			page = page.prev
		}
	}
	return page
}

func (p *regexpPage) slot(pc int) *regexpSlot {
	return &p.at(pc / 256).slots[pc%256]
}

func (r *hostRegexp) MatchString(host string) bool {
	var first regexpPage
	return r.withPages(host, &first)
}

func (r *hostRegexp) withPages(host string, p *regexpPage) bool {
	if p.index >= (len(r.prog.Inst)-1)/len(p.slots) {
		return r.run(host, p)
	}
	index := p.index + 1
	next := regexpPage{prev: p, skip: p.at(index & (index - 1)), index: index}
	return r.withPages(host, &next)
}

func (p *regexpPage) push(head *int, pc int, stamp uint8) {
	if pc == 0 { // instruction zero is the failure state and list terminator
		return
	}
	s := p.slot(pc)
	i := stamp & 1
	if s.seen[i] != stamp {
		s.seen[i] = stamp
		s.next[i] = *head
		*head = pc
	}
}

func (r *hostRegexp) run(host string, p *regexpPage) bool {
	var head int
	before := rune(-1)
	for pos := 0; pos <= len(host); pos++ {
		after := rune(-1)
		if pos < len(host) {
			after = rune(foldByte(host[pos]))
		}
		ctx := syntax.EmptyOpContext(before, after)
		stamp := uint8(pos + 1)
		p.push(&head, r.prog.Start, stamp)
		var next int
		for head != 0 {
			pc := head
			head = p.slot(pc).next[stamp&1]
			inst := &r.prog.Inst[pc]
			switch inst.Op {
			case syntax.InstMatch:
				return true
			case syntax.InstAlt, syntax.InstAltMatch:
				p.push(&head, int(inst.Arg), stamp)
				p.push(&head, int(inst.Out), stamp)
			case syntax.InstCapture, syntax.InstNop:
				p.push(&head, int(inst.Out), stamp)
			case syntax.InstEmptyWidth:
				if uint32(ctx)&inst.Arg == inst.Arg {
					p.push(&head, int(inst.Out), stamp)
				}
			case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
				if after >= 0 && inst.MatchRune(after) {
					p.push(&next, int(inst.Out), stamp+1)
				}
			case syntax.InstFail:
			}
		}
		head, before = next, after
	}
	return false
}
