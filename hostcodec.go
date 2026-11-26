package geomatch

import (
	"net/netip"
	"strings"
	"unicode/utf8"
)

// This file is the canonical source for the standalone host codecs.
// Modules with a standard-library-only boundary can generate a local copy
// from this file and run the vectors in hostcodec_test.go.

// legacyIPv4 parses host as inet_aton does, which system resolvers use for
// numeric hosts: one to four parts, each decimal, octal with a leading 0 or
// hexadecimal with 0x, the last filling the remaining bytes. This includes
// the dotted decimal form that netip.ParseAddr reads.
func legacyIPv4(host string) (netip.Addr, bool) {
	if host == "" || host[0] < '0' || host[0] > '9' {
		return netip.Addr{}, false
	}
	var parts [4]uint64
	n := 0
	for part := range strings.SplitSeq(host, ".") {
		if n == len(parts) {
			return netip.Addr{}, false
		}
		v, ok := legacyNumber(part)
		if !ok {
			return netip.Addr{}, false
		}
		parts[n] = v
		n++
	}
	// The last part fills the bytes that the others leave.
	limits := [4]uint64{1<<32 - 1, 1<<24 - 1, 1<<16 - 1, 1<<8 - 1}
	var v uint64
	for i := range n - 1 {
		if parts[i] > 0xff {
			return netip.Addr{}, false
		}
		v |= parts[i] << (24 - 8*i)
	}
	if parts[n-1] > limits[n-1] {
		return netip.Addr{}, false
	}
	v |= parts[n-1]
	return netip.AddrFrom4([4]byte{byte(v >> 24 & 0xff), byte(v >> 16 & 0xff), byte(v >> 8 & 0xff), byte(v & 0xff)}), true
}

// legacyNumber parses one part of a legacy IPv4 address.
func legacyNumber(s string) (uint64, bool) {
	base := 10
	switch {
	case s == "":
		return 0, false
	case len(s) >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X'):
		s, base = s[2:], 16
		if s == "" {
			return 0, true // inet_aton reads a bare 0x as 0
		}
	case len(s) >= 2 && s[0] == '0':
		s, base = s[1:], 8
	}
	var v uint64
	for i := range len(s) {
		d := uint64(16)
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			d = uint64(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint64(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = uint64(c-'A') + 10
		}
		if d >= uint64(base) {
			return 0, false
		}
		if v = v*uint64(base) + d; v > 1<<32-1 {
			return 0, false
		}
	}
	return v, true
}

// Parameters of punycode, RFC 3492 section 5.
const (
	punyBase        = 36
	punyTMin        = 1
	punyTMax        = 26
	punySkew        = 38
	punyDamp        = 700
	punyInitialBias = 72
	punyInitialN    = 128
	punyMaxDelta    = 1 << 30 // far above what a host label of 63 bytes needs
)

// writePunycode writes the punycode of label, which must be valid UTF-8, to
// b, as RFC 3492 section 6.3 encodes it. It reports false if the label is
// too long to encode, leaving b partly written.
func writePunycode(b *strings.Builder, label string) bool {
	start := b.Len()
	if len(label) > 63*utf8.UTFMax || utf8.RuneCountInString(label) > 63 {
		return false
	}
	basic := 0
	for _, r := range label {
		if r < utf8.RuneSelf {
			b.WriteRune(r)
			basic++
		}
	}
	runes := utf8.RuneCountInString(label)
	handled := basic
	if basic > 0 {
		b.WriteByte('-')
	}
	n, delta, bias := rune(punyInitialN), 0, punyInitialBias
	for handled < runes {
		next := utf8.MaxRune + 1
		for _, r := range label {
			if r >= n && r < next {
				next = r
			}
		}
		if int(next-n) > (punyMaxDelta-delta)/(handled+1) {
			return false
		}
		delta += int(next-n) * (handled + 1)
		n = next
		for _, r := range label {
			if r < n {
				if delta++; delta > punyMaxDelta {
					return false
				}
				continue
			}
			if r != n {
				continue
			}
			q := delta
			for k := punyBase; ; k += punyBase {
				t := min(max(k-bias, punyTMin), punyTMax)
				if q < t {
					break
				}
				b.WriteByte(punyDigit(t + (q-t)%(punyBase-t)))
				q = (q - t) / (punyBase - t)
			}
			b.WriteByte(punyDigit(q))
			bias = punyAdapt(delta, handled+1, handled == basic)
			delta = 0
			handled++
		}
		delta++
		n++
	}
	return b.Len()-start <= 63-len("xn--")
}

// punyDigits are the digits of a punycode number, from value 0 to 35.
const punyDigits = "abcdefghijklmnopqrstuvwxyz0123456789"

func punyDigit(d int) byte {
	return punyDigits[d]
}

func punyAdapt(delta, points int, first bool) int {
	if first {
		delta /= punyDamp
	} else {
		delta /= 2
	}
	delta += delta / points
	k := 0
	for delta > ((punyBase-punyTMin)*punyTMax)/2 {
		delta /= punyBase - punyTMin
		k += punyBase
	}
	return k + (punyBase-punyTMin+1)*delta/(delta+punySkew)
}
