package geomatch

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// normalHost returns host in the form that rules and queries match in:
// lowercase, with IDNA dot variants replaced by ASCII dots,
// without a trailing dot, and with every label that holds non-ASCII
// characters in its xn-- form, as names travel in TLS and DNS and as geosite
// files hold them. It reports false for a host that cannot be encoded, such
// as one with invalid UTF-8. Names that need the mappings of IDNA beyond
// lowercasing are best written in their xn-- form.
func normalHost(host string) (string, bool) {
	if len(host) > 254*utf8.UTFMax || !utf8.ValidString(host) {
		return "", false
	}
	if !isASCII(host) {
		host = strings.Map(func(r rune) rune { return unicode.ToLower(foldDot(r)) }, host)
	} else {
		host = strings.ToLower(host)
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" || hasSpace(host) || strings.ContainsAny(host, "/?#@:%*[]\\\\") {
		return "", false
	}
	name, ok := asciiHost(host)
	if !ok || !validName(name) {
		return "", false
	}
	return name, true
}

const maxDomainLen = 253

// validName checks DNS text lengths and label boundaries; underscores are supported.
func validName(host string) bool {
	if len(host) == 0 || len(host) > maxDomainLen {
		return false
	}
	n := 0
	for i := range len(host) {
		c := host[i]
		if c == '.' {
			if n == 0 || n > 63 {
				return false
			}
			n = 0
			continue
		}
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-':
		default:
			return false
		}
		n++
	}
	return n > 0 && n <= 63
}

// asciiHost returns host, with mapped dots and lowercase labels, with every label that
// holds non-ASCII characters in its IDNA ASCII form, "xn--" and the punycode
// of the label. It reports false for a label that cannot be encoded.
func asciiHost(host string) (string, bool) {
	if isASCII(host) {
		return host, true
	}
	var b strings.Builder
	b.Grow(len(host) + 8)
	for rest, more := host, true; more; {
		var label string
		label, rest, more = strings.Cut(rest, ".")
		if isASCII(label) {
			b.WriteString(label)
		} else {
			b.WriteString("xn--")
			if !writePunycode(&b, label) {
				return "", false
			}
		}
		if more {
			b.WriteByte('.')
		}
	}
	return b.String(), true
}

func foldDot(r rune) rune {
	switch r {
	case '。', '．', '｡':
		return '.'
	}
	return r
}
