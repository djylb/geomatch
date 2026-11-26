package geomatch

import (
	"net"
	"net/netip"
	"reflect"
	"strconv"
)

// Policy allows or denies addresses by an allowlist, a denylist, or both:
//
//   - With only Allow, it allows the addresses that Allow matches.
//   - With only Deny, it allows all but those that Deny matches.
//   - With both, an address that one matches gets that list's answer, and
//     Priority decides for one that both match. Addresses that neither
//     matches are denied with DenyFirst, as an allowlist with exceptions
//     denies them, and allowed with AllowFirst, as a denylist with
//     exceptions allows them.
//   - With neither, as the zero Policy, it allows everything.
//
// A list is not set only if it is nil or a nil *Matcher: leave the list of
// configuration that has none nil. Any Matcher is a set list, also one of no
// rules, such as one whose rules were all skipped or rejected for missing
// geodata or kinds a Compiler does not allow: an allowlist then allows
// nothing rather than everything, so that failing rules fail closed.
// Mode.Policy makes the Policy of configuration that has a mode and rules,
// where an allowlist without rules allows nothing too.
//
// Like those of Matcher, its methods come in seven forms, by the kind of
// address. Allows reports whether an address is allowed, and Decide also
// which rule decided, at more cost when a rule matches.
//
// Rules with ports (Rule.Ports) decide only addresses whose port the query
// has: for an address without a port, such as a bare host or a netip.Addr,
// a rule with ports of Deny does not match, and one of Allow matches by its
// address, so that a program that checks addresses only is not denied by
// ports; Decide then reports that rule of Allow. An address whose port
// cannot be read, such as host:https, matches the rules with ports of Deny
// by address and none of Allow, so that it is denied either way.
type Policy struct {
	// Name, if set, names the policy, as "global" or "user 7", in its
	// Decisions and their text, such as for the levels of Levels.
	Name string
	// Allow and Deny are the lists: a *Matcher, or a *Live, whose Matcher
	// the policy then follows as geodata changes.
	Allow MatcherSource
	Deny  MatcherSource
	// Priority decides for an address that both lists match.
	Priority Priority
}

// WithName returns p named name, as in ModeAllowlist.Policy(rules).WithName("user 7").
//
//goland:noinspection GoMixedReceiverTypes
func (p Policy) WithName(name string) Policy {
	p.Name = name
	return p
}

// MatcherSource provides a Matcher to a Policy or a Router: a *Matcher
// provides itself, and a *Live its current Matcher. Use a pointer for a
// custom dynamic source shared between roles so its identity is comparable.
type MatcherSource interface {
	Matcher() *Matcher
}

// sourceMatcher returns the Matcher of s, or nil.
func sourceMatcher(s MatcherSource) *Matcher {
	if s == nil {
		return nil
	}
	return s.Matcher()
}

// Allows reports whether the policy allows addr, as Matcher.Match reads it.
// An address that cannot be read matches no rule.
func (p Policy) Allows(addr string) bool { return p.allows(addrTarget(addr)) }

// AllowsIP reports whether the policy allows ip.
func (p Policy) AllowsIP(ip netip.Addr) bool { return p.allows(ipTarget(ip)) }

// AllowsAddrPort reports whether the policy allows the address and port of
// ap, as Matcher.MatchAddrPort reads them.
func (p Policy) AllowsAddrPort(ap netip.AddrPort) bool { return p.allows(addrPortTarget(ap)) }

// AllowsDomain reports whether the policy allows host, as
// Matcher.MatchDomain reads it.
func (p Policy) AllowsDomain(host string) bool { return p.allows(domainTarget(host)) }

// AllowsDomainPort reports whether the policy allows a domain name and port,
// as Matcher.MatchDomainPort reads them.
func (p Policy) AllowsDomainPort(host string, port uint16) bool {
	return p.allows(domainPortTarget(host, port))
}

// AllowsNetAddr reports whether the policy allows a, such as a connection's
// RemoteAddr, as Matcher.MatchNetAddr reads it.
func (p Policy) AllowsNetAddr(a net.Addr) bool { return p.allows(netAddrTarget(a)) }

// AllowsHostIP reports whether the policy allows a domain name and the IP
// address it resolved to, as Matcher.MatchHostIP reads them: a list matches
// them if it matches either.
func (p Policy) AllowsHostIP(host string, ip netip.Addr) bool {
	return p.allows(hostIPTarget(host, ip))
}

// Decision is the answer of a Policy or Levels for an address, with the rule
// that decided.
type Decision struct {
	Allowed bool
	// Matched reports whether a rule decided; Rule is that rule, of the
	// allowlist if Allowed and of the denylist otherwise.
	Matched bool
	Rule    RuleView
	// Level is the index of the policy that decided among Levels, or -1 if
	// none did. It is 0 for a single Policy.
	Level int
	// Name is the Name of the policy that decided, or "".
	Name string
}

// String describes d for logs, as "denied by geoip:cn (user)" or "allowed:
// no rule matched"; it names the policy by Name, or else among Levels by
// number after the first.
func (d Decision) String() string {
	verdict := "denied"
	if d.Allowed {
		verdict = "allowed"
	}
	level := ""
	switch {
	case d.Name != "":
		level = " (" + d.Name + ")"
	case d.Level > 0:
		level = " (level " + strconv.Itoa(d.Level) + ")"
	}
	if !d.Matched {
		return verdict + ": no rule matched" + level
	}
	return verdict + " by " + d.Rule.String() + level
}

// Decide is Allows that also reports the rule that decided, for logging.
func (p Policy) Decide(addr string) Decision { return p.decide(addrTarget(addr)) }

// DecideIP is Decide for an IP address.
func (p Policy) DecideIP(ip netip.Addr) Decision { return p.decide(ipTarget(ip)) }

// DecideAddrPort is Decide for an address and port.
func (p Policy) DecideAddrPort(ap netip.AddrPort) Decision { return p.decide(addrPortTarget(ap)) }

// DecideDomain is Decide for a domain name.
func (p Policy) DecideDomain(host string) Decision { return p.decide(domainTarget(host)) }

// DecideDomainPort is Decide for a domain name and port.
func (p Policy) DecideDomainPort(host string, port uint16) Decision {
	return p.decide(domainPortTarget(host, port))
}

// DecideNetAddr is Decide for a net.Addr.
func (p Policy) DecideNetAddr(a net.Addr) Decision { return p.decide(netAddrTarget(a)) }

// DecideHostIP is Decide for a domain name and its IP address.
func (p Policy) DecideHostIP(host string, ip netip.Addr) Decision {
	return p.decide(hostIPTarget(host, ip))
}

// HasIPRules reports whether a list of p has rules that match IP addresses,
// so that a caller with a host name resolves it, for AllowsHostIP, only when
// an address could change the answer.
func (p Policy) HasIPRules() bool {
	return sourceMatcher(p.Allow).HasIPRules() || sourceMatcher(p.Deny).HasIPRules()
}

// HasDomainRules reports whether a list of p has rules that match domain
// names.
func (p Policy) HasDomainRules() bool {
	return sourceMatcher(p.Allow).HasDomainRules() || sourceMatcher(p.Deny).HasDomainRules()
}

// HasPortRules reports whether a list of p has rules with ports, so that a
// caller passes the port of an address only when it could change the
// answer.
func (p Policy) HasPortRules() bool {
	return sourceMatcher(p.Allow).HasPortRules() || sourceMatcher(p.Deny).HasPortRules()
}

type policyLists struct {
	first, second *Matcher
	firstAllows   bool
}

func (p Policy) lists() policyLists {
	allow, allowRequired := unwrapList(p.Allow)
	deny, denyRequired := unwrapList(p.Deny)
	a := sourceMatcher(allow)
	d := a
	if !sameSourcePossible(allow, deny) || allow != deny {
		d = sourceMatcher(deny)
	}
	if a == nil && allowRequired {
		a = matchNothing
	}
	if d == nil && denyRequired {
		d = matchNothing
	}
	if p.Priority == AllowFirst {
		return policyLists{a, d, true}
	}
	return policyLists{d, a, false}
}

// Unwrap mode-created lists before comparing source identities.
func unwrapList(s MatcherSource) (MatcherSource, bool) {
	required := false
	for {
		list, ok := s.(allowlist)
		if !ok {
			return s, required
		}
		s, required = list.rules, true
	}
}

func sameSourcePossible(a, b MatcherSource) bool {
	if a == nil || b == nil {
		return false
	}
	switch a.(type) {
	case *Matcher, *Live, *IPSet:
		return true
	}
	return reflect.ValueOf(a).Comparable()
}

func (l policyLists) unmatched() bool {
	if l.firstAllows {
		return l.first == nil || l.second != nil
	}
	return l.second == nil
}

func (l policyLists) match(t target) (bool, bool) {
	if l.first.match(t, l.firstAllows) {
		return l.firstAllows, true
	}
	if l.second.match(t, !l.firstAllows) {
		return !l.firstAllows, true
	}
	return l.unmatched(), false
}

func (p Policy) allows(t target) bool { allowed, _ := p.lists().match(t); return allowed }

func (p Policy) decide(t target) Decision {
	l := p.lists()
	if rule, ok := l.first.find(t, l.firstAllows); ok {
		return Decision{Allowed: l.firstAllows, Matched: true, Rule: rule, Name: p.Name}
	}
	if rule, ok := l.second.find(t, !l.firstAllows); ok {
		return Decision{Allowed: !l.firstAllows, Matched: true, Rule: rule, Name: p.Name}
	}
	return Decision{Allowed: l.unmatched(), Name: p.Name}
}
