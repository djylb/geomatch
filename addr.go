package geomatch

import (
	"net"
	"net/netip"
	"strings"
)

// HostOf returns the host of addr, which may be a bare host or IP address,
// host:port, [IPv6]:port, or a URL such as https://user@host:443/path or a
// scheme-relative //host/path. The host is lowercased, without brackets,
// IPv6 zone or trailing dot, with internationalized labels in their xn--
// form. It returns "" if there is no host. A backslash ends the host, as
// browsers read it as a slash.
//
// Match reads a host in the legacy forms of IPv4 that system resolvers
// accept, such as 127.1, 2130706433 or 0x7f.0.0.1, as the IPv4 address it
// stands for, so that IP rules see the address a program would connect to.
func HostOf(addr string) string {
	host, _ := hostPortOf(addr)
	return lowerASCII(host)
}

// hostPortOf returns the host of addr as HostOf does, and its port as
// target.port holds it: the port after host: or [IPv6]:, or the default
// port of a URL's scheme.
func hostPortOf(addr string) (string, int32) {
	a := scanAuthority(addr)
	host := a.hostname()
	port := portField(a.scheme, a.port)
	if strings.Contains(host, ":") || a.bracket {
		if _, err := netip.ParseAddr(host); err == nil {
			return host, port
		}
		return "", port
	}
	if isASCII(host) {
		host = strings.TrimSuffix(host, ".")
		if validName(host) {
			return host, port
		}
		return "", port
	}
	name, _ := normalHost(host)
	return name, port
}

// target is what a query matches: an IP address, unmapped and without a
// zone, a normalized host name, and a port. Any may be missing; the zero
// target matches nothing.
type target struct {
	host string
	ip   netip.Addr
	// port is the port + 1, 0 for none, or -1 for one that cannot be read;
	// portOf reads it.
	port int32
}

// portOf returns the port of t: a port, portNone or portBad.
func (t *target) portOf() int32 {
	switch {
	case t.port > 0:
		return t.port - 1
	case t.port == 0:
		return portNone
	}
	return portBad
}

// addrTarget reads the host of addr, as its IP address if it is one, and
// its port.
func addrTarget(addr string) target {
	host, port := hostPortOf(addr)
	if ip, ok := hostIP(host); ok {
		return target{ip: ip, port: port}
	}
	return target{host: host, port: port}
}

// hostIP parses host, as HostOf returns it, as an IP address: a host with a
// colon as netip.ParseAddr reads it, and others in the forms of IPv4 that
// legacyIPv4 reads, dotted decimal among them. It allocates only for a host
// with a colon that is no address, for the error of netip.ParseAddr. The
// address is unmapped and without a zone.
func hostIP(host string) (netip.Addr, bool) {
	if strings.IndexByte(host, ':') < 0 {
		return legacyIPv4(host)
	}
	ip, err := netip.ParseAddr(host)
	return normalAddr(ip), err == nil
}

// normalAddr returns ip as queries and rules match it: an IPv4-mapped
// address as IPv4, without a zone.
func normalAddr(ip netip.Addr) netip.Addr {
	return ip.Unmap().WithZone("")
}

func ipTarget(ip netip.Addr) target {
	return target{ip: normalAddr(ip)}
}

func addrPortTarget(ap netip.AddrPort) target {
	return target{ip: normalAddr(ap.Addr()), port: int32(ap.Port()) + 1}
}

// netPort returns the port of a *net.TCPAddr or *net.UDPAddr as
// target.port holds it.
func netPort(port int) int32 {
	if port < 0 || port > 65535 {
		return -1
	}
	return int32(port) + 1
}

// domainTarget reads host as a domain name only: an IP address, also in a
// legacy form, is no target.
func domainTarget(host string) target {
	name, port := hostPortOf(host)
	if _, ok := hostIP(name); ok {
		return target{}
	}
	return target{host: name, port: port}
}

// domainPortTarget reads host as a domain name only, as domainTarget does,
// with port as its port.
func domainPortTarget(host string, port uint16) target {
	t := domainTarget(host)
	if t.host != "" {
		t.port = int32(port) + 1
	}
	return t
}

// hostIPTarget reads a domain name and an IP address, such as the one it
// resolved to; either may be missing.
func hostIPTarget(host string, ip netip.Addr) target {
	t := domainTarget(host)
	t.ip = normalAddr(ip)
	return t
}

// netAddrTarget reads the IP address of an IP net.Addr, and the String of
// other addresses but Unix sockets.
func netAddrTarget(a net.Addr) target {
	switch a := a.(type) {
	case nil, *net.UnixAddr:
		return target{}
	case *net.TCPAddr:
		if a == nil {
			return target{}
		}
		return netIPTarget(a.IP, netPort(a.Port))
	case *net.UDPAddr:
		if a == nil {
			return target{}
		}
		return netIPTarget(a.IP, netPort(a.Port))
	case *net.IPAddr:
		if a == nil {
			return target{}
		}
		return netIPTarget(a.IP, 0)
	}
	return addrTarget(a.String())
}

// Zones do not participate in matching. Read the IP bytes directly so a
// query with a new zone does not intern it merely to discard it.
func netIPTarget(raw net.IP, port int32) target {
	ip, _ := netip.AddrFromSlice(raw)
	return target{ip: normalAddr(ip), port: port}
}
