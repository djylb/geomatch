package geomatch

import (
	"errors"
	"slices"
)

type builder struct {
	geo        *GeoData // nil until a geo rule needs one, without a GeoData
	ips        ipSetBuilder
	geoIPs     []*ipSet
	inverse    []*ipSet
	domains    domainSet
	sites      []*domainSet
	probes     []probe
	sourceKeys map[fileKey]bool
	sources    []source
	// The rules with ports: one builder for each set of ports, by its
	// text, in the order first used, and one of them all.
	groups    map[string]int
	groupList []portBuilder
	allPorted *builder
	view      view // the files of the GeoData, read once
	ipRules   int
	domRules  int
	portRules int
	anyAddr   bool // a port rule, in a builder of ports
}

type portBuilder struct {
	b     *builder
	ports []PortRange
}

func newBuilder(geo *GeoData) *builder {
	return &builder{geo: geo, view: geo.view()}
}

// geoData returns the GeoData of geo rules. Without one, the builder makes
// its own, without files, which indexes the files that ext: rules name by
// absolute paths, and with which the Matcher reports them Stale.
func (c *builder) geoData() *GeoData {
	if c.geo == nil {
		c.geo = &GeoData{}
	}
	return c.geo
}

func (c *builder) finish() *Matcher {
	// Several geo entries become one set, so that a query looks once; they
	// come from geo rules, which set geo.
	if len(c.geoIPs) > 1 {
		c.geoIPs = []*ipSet{c.geo.mergedIPs(c.geoIPs)}
	}
	if len(c.sites) > 1 {
		c.sites = []*domainSet{c.geo.mergedSites(c.sites)}
	}
	m := &Matcher{
		ipSets:    c.geoIPs,
		inverse:   c.inverse,
		domSets:   c.sites,
		ipRules:   c.ipRules,
		domRules:  c.domRules,
		portRules: c.portRules,
		anyAddr:   c.anyAddr,
		probes:    c.probes,
		snapshot:  snapshot{geo: c.geo, cfgGen: c.view.cfgGen, sources: c.sources},
	}
	if own := c.ips.build(); own.ranges() > 0 {
		m.ipSets = append([]*ipSet{own}, m.ipSets...)
	}
	if c.domains.finish(); c.domains.active {
		m.domSets = append([]*domainSet{&c.domains}, m.domSets...)
	}
	if len(c.groupList) > 0 {
		groups := make([]portGroup, len(c.groupList))
		for i, g := range c.groupList {
			groups[i] = portGroup{ports: g.ports, m: g.b.finish()}
		}
		all := groups[0].m
		if len(groups) > 1 {
			all = c.allPorted.finish()
		}
		m.ports = newPortIndex(groups, all)
	}
	if len(m.probes) > 0 {
		m.explain = newExplainIndex(m.probes)
	}
	return m
}

// add compiles a parsed rule.
func (c *builder) add(r Rule, re *hostRegexp) error {
	ports := r.Ports
	if r.Kind != RulePort && len(ports) == 1 && ports[0] == (PortRange{0, 65535}) {
		ports = nil
	}
	p := probe{rule: r, ports: ports}
	switch r.Kind {
	case RuleGeoIP, RuleASN, RuleGeoSite, RuleExt:
		geo, site, src, err := c.geoData().compiledRule(c.view, r)
		c.addSource(src)
		if err != nil {
			if !errors.Is(err, ErrInvalidRule) {
				err = withClass(err, ErrGeoData)
			}
			return withClass(err, errFileDependency)
		}
		p.geo, p.site = geo, site
	case RuleRegexp:
		p.re = re
	case RulePort:
		if len(r.Ports) == 0 {
			return ErrInvalidRule
		}
	default: // Other kinds need no external data or compiled expression.
	}
	if len(p.ports) > 0 {
		c.addPorted(p)
	} else {
		c.install(p)
	}
	switch {
	case r.Kind == RulePort:
		c.ipRules++
		c.domRules++
	case r.Kind == RuleIP, r.Kind == RuleGeoIP, r.Kind == RuleASN, r.Kind == RuleExt && p.geo != nil:
		c.ipRules++
	default:
		c.domRules++
	}
	c.probes = append(c.probes, p)
	return nil
}

// addPorted compiles a rule with ports into the builder of its ports, and
// of all of them.
func (c *builder) addPorted(p probe) {
	r := p.rule
	key := portsText(r.Ports)
	i, ok := c.groups[key]
	if !ok {
		if c.groups == nil {
			c.groups = make(map[string]int)
		}
		i = len(c.groupList)
		c.groups[key] = i
		c.groupList = append(c.groupList, portBuilder{ports: r.Ports, b: &builder{geo: c.geo, view: c.view}})
		if c.allPorted == nil {
			c.allPorted = &builder{geo: c.geo, view: c.view}
		}
	}
	c.groupList[i].b.geo, c.allPorted.geo = c.geo, c.geo
	c.groupList[i].b.install(p)
	c.allPorted.install(p)
	c.portRules++
}

func (b *ipSetBuilder) addRule(r *Rule) {
	if r.Last.IsValid() {
		b.addRange(r.Prefix.Addr(), r.Last)
	} else {
		b.addPrefix(r.Prefix)
	}
}

func (c *builder) install(p probe) {
	r := p.rule
	switch r.Kind {
	case RuleIP:
		c.ips.addRule(&r)
	case RuleGeoIP, RuleASN, RuleGeoSite, RuleExt:
		if p.geo != nil {
			c.addGeoIPSet(p.geo, r.Negate)
		} else {
			c.addSiteSet(p.site)
		}
	case RuleFull, RuleDomain, RuleSubdomain:
		c.domains.addName(r.Value, nameFlags(r.Kind))
	case RuleKeyword:
		c.domains.addKeyword(r.Value)
	case RuleRegexp:
		c.domains.addCompiledRegexp(p.re)
	case RuleDotless:
		if r.Value == "" {
			c.domains.dotlessAny = true
		} else {
			c.domains.dotless = append(c.domains.dotless, r.Value)
		}
	case RulePort:
		c.anyAddr = true
	}
}

// addSource records a geodata file that a rule read, or failed to.
func (c *builder) addSource(src *source) {
	if src == nil || c.sourceKeys[src.key] {
		return
	}
	if c.sourceKeys == nil {
		c.sourceKeys = make(map[fileKey]bool)
	}
	c.sourceKeys[src.key] = true
	c.sources = append(c.sources, *src)
}

func (c *builder) addGeoIPSet(geo *geoIPSet, negate bool) {
	list := &c.geoIPs
	if negate != geo.inverse {
		list = &c.inverse
	}
	if !slices.Contains(*list, geo.set) {
		*list = append(*list, geo.set)
	}
}

func (c *builder) addSiteSet(site *domainSet) {
	if !slices.Contains(c.sites, site) {
		c.sites = append(c.sites, site)
	}
}
