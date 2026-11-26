package geomatch

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

func TestLegacyAddressVectors(t *testing.T) {
	for _, octets := range [][4]byte{{127, 0, 0, 1}, {192, 168, 1, 1}, {10, 0, 0, 1}, {}} {
		want := netip.AddrFrom4(octets)
		forms := []string{
			want.String(), strconv.FormatUint(uint64(binary.BigEndian.Uint32(octets[:])), 10),
			fmt.Sprintf("%#x.0%o.%d.%d", octets[0], octets[1], octets[2], octets[3]),
			fmt.Sprintf("%d.%d.%d", octets[0], octets[1], binary.BigEndian.Uint16(octets[2:])),
		}
		if octets[1] == 0 && octets[2] == 0 {
			forms = append(forms, fmt.Sprintf("%d.%d", octets[0], octets[3]))
		}
		if want.IsUnspecified() {
			forms = append(forms, "0x")
		}
		for _, host := range forms {
			if ip, ok := legacyIPv4(host); !ok || ip != want {
				t.Errorf("legacyIPv4(%q) = %v, %v; want %v", host, ip, ok, want)
			}
		}
	}
	for _, host := range []string{strings.Repeat("1.", 4) + "1", "08", "0x1g", "256." + strings.Repeat("1.", 2) + "1", strings.Repeat("1.", 3) + "256", "4294967296", "a.1", "1..2", "", "sample"} {
		if ip, ok := legacyIPv4(host); ok {
			t.Errorf("legacyIPv4(%q) = %v", host, ip)
		}
	}
}

func TestPunycodeVectors(t *testing.T) {
	for label, want := range map[string]string{"bücher": "bcher-kva", "例子": "fsqu00a", strings.Repeat("é", 57): "9c" + strings.Repeat("a", 57)} {
		var b strings.Builder
		if !writePunycode(&b, label) || b.String() != want {
			t.Errorf("label %q encoded as %q", label, b.String())
		}
	}
	for _, label := range []string{strings.Repeat("é", 58), strings.Repeat("世", 64)} {
		var b strings.Builder
		if writePunycode(&b, label) {
			t.Fatal("encoded overlength A-label")
		}
	}
}
