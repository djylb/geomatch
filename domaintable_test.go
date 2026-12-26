package geomatch

import (
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"
)

// TestDomainTableAgainstNaive compares the table with checking every name.
func TestDomainTableAgainstNaive(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	label := func() string { return []string{"a", "b", "ab", "x-y", "com", "cn", "0"}[r.IntN(7)] }
	name := func() string {
		parts := make([]string, r.IntN(4)+1)
		for i := range parts {
			parts[i] = label()
		}
		return strings.Join(parts, ".")
	}
	for range 100 {
		names := map[string]uint8{}
		for range r.IntN(30) + 1 {
			names[name()] |= uint8(r.IntN(3) + 1)
		}
		table := newDomainTable(names)
		for range 200 {
			host := name()
			want := names[host]&nameExact != 0
			for n, f := range names {
				if f&nameSub != 0 && strings.HasSuffix(host, "."+n) {
					want = true
				}
			}
			if got := table.match(host); got != want {
				t.Fatalf("match(%q) = %v, want %v for %v", host, got, want, names)
			}
		}
	}
	if newDomainTable(nil) != nil {
		t.Fatal("empty table")
	}
}

// Compare the packed records and their merged form with direct suffix
// lookup, including collisions, combined flags and a maximum-length name.
func TestPackedDomainTable(t *testing.T) {
	var a, b domainSet
	names := make(map[string]uint8)
	for i := range 5000 {
		name := "n" + strconv.Itoa(i) + ".example"
		f := uint8(i%3 + 1)
		a.addName(name, f)
		names[name] = f
		if i%5 == 0 {
			b.addName(name, nameSub)
			names[name] |= nameSub
		}
	}
	longest := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 61)
	b.addName(longest, nameExact)
	names[longest] = nameExact
	a.finish()
	b.finish()
	merged := mergeDomainSets([]*domainSet{&a, &b})
	for name, f := range names {
		for _, host := range []string{strings.ToUpper(name), "x." + name, name + ".invalid"} {
			want := matchName(host, name, f)
			if merged.match(host) != want || (a.match(host) || b.match(host)) != want {
				t.Fatalf("wrong flags for %q, wanted %d", host, f)
			}
		}
	}
}

func tableOf(tb testing.TB, names map[string]uint8) *domainTable {
	tb.Helper()
	table := newDomainTable(names)
	if table == nil {
		tb.Fatal("no table")
	}
	return table
}

func TestPackedNameBounds(t *testing.T) {
	over := strings.Repeat("a", 256)
	table := tableOf(t, map[string]uint8{over: nameExact, over[:254]: nameSub, "ok": nameExact})
	if !table.match("OK") || table.match(over) || len(table.data) != 4 {
		t.Fatal("overlong name entered the packed records")
	}
}

func TestDomainPages(t *testing.T) {
	names := map[string]uint8{"alpha": nameExact, "beta": nameSub, "gamma": nameExact}
	set := &domainSet{table: domainPages(names, 1), active: true}
	merged := mergeDomainSets([]*domainSet{set})
	for _, host := range []string{"alpha", "x.beta", "gamma"} {
		if !set.match(host) || !merged.match(host) {
			t.Fatal("missing paged entry", host)
		}
	}
}

// Check the size immediately above a power-of-two boundary. A matching
// tag and starting slot must still require an exact text comparison.
func TestDomainSlotBudget(t *testing.T) {
	names := make(map[string]uint8, 9)
	for i := range 9 {
		names[strconv.Itoa(i)] = nameExact
	}
	table := tableOf(t, names)
	if len(table.slots) != 14 {
		t.Fatalf("got %d slots for %d names", len(table.slots), len(names))
	}
	for name := range names {
		h := rollHash(name)
		if table.lookup(h, name) != nameExact || table.lookup(h, "x") != 0 {
			t.Fatalf("wrong collision result for %q", name)
		}
	}
}
