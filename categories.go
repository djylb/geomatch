package geomatch

import (
	"maps"
	"net/netip"
	"slices"
)

// IPCategories returns all codes in the named geoip file that match ip,
// including reverse matches, sorted as in IPCodes. Use an empty file name
// for the configured file. Only entries in the file are considered.
// Use this full-file scan for diagnostics, outside the per-flow routing path.
func (g *GeoData) IPCategories(file string, ip netip.Addr) ([]string, error) {
	return g.categories(file, kindIP, ipTarget(ip))
}

// SiteCategories returns all codes in the named geosite file that match
// host, sorted as in SiteCodes. It uses the same normalization as MatchDomain
// and no attribute filter. Use this full-file scan for diagnostics, outside
// the per-flow routing path.
func (g *GeoData) SiteCategories(file, host string) ([]string, error) {
	return g.categories(file, kindSite, domainTarget(host))
}

func (g *GeoData) categories(file string, kind int, t target) ([]string, error) {
	if !t.ip.IsValid() && t.host == "" {
		return nil, nil
	}
	// Pin one handle for the scan, including when the file is replaced.
	k, o, err := g.named(file, kind)
	if err != nil {
		return nil, prefixed(err)
	}
	defer func() { _ = o.handle.Close() }()
	var matches []string
	for _, code := range slices.Sorted(maps.Keys(o.file.index)) {
		geo, site, err := o.compile(k.name, code, code, nil, kind)
		if err != nil {
			return nil, prefixed(err)
		}
		p := probe{geo: geo, site: site, rule: Rule{Kind: RuleExt}}
		if p.match(t) {
			matches = append(matches, code)
		}
	}
	return matches, nil
}
