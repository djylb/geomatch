package geomatch

import (
	"bytes"
	"slices"
	"testing"
)

func TestSubset(t *testing.T) {
	for _, tt := range []struct {
		asn         bool
		input, want string
		codes, keep []string
	}{
		{false, "\x0a\x04\x0a\x02US\x0a\x04\x0a\x02CN", "\x0a\x04\x0a\x02CN", []string{"CN", "US"}, []string{"cn"}},
		{true, "192.0.2.0/24,42\n198.51.100.0/24,12", "198.51.100.0/24,12\n", []string{"12", "42"}, []string{"12"}},
	} {
		for n := 1; n <= len(tt.input); n++ {
			var out bytes.Buffer
			s := NewSubset(&out, tt.asn, tt.keep, GeoLimits{})
			b := []byte(tt.input)
			for len(b) > 0 {
				k := min(n, len(b))
				if _, err := s.Write(b[:k]); err != nil {
					t.Fatal(err)
				}
				b = b[k:]
			}
			c, err := s.Finish()
			if err != nil || !slices.Equal(c, tt.codes) || out.String() != tt.want {
				t.Fatalf("%d %q %v %v", n, out.String(), c, err)
			}
		}
	}
	for _, input := range []string{"\x0a", "\x0a\x05\x0a\x02US", "\x0a\x04\x0a\x03US"} {
		var out bytes.Buffer
		s := NewSubset(&out, false, nil, GeoLimits{})
		_, err := s.Write([]byte(input))
		if err == nil {
			_, err = s.Finish()
		}
		if err == nil {
			t.Errorf("accepted %q", input)
		}
	}
}
