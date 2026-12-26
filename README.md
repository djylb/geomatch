# geomatch

**Decide what to do with an address, by rules like `10.0.0.0/8`,
`domain:example.com` or `geoip:de`: allow it, deny it, or choose a route.**

Use it when

- an admin page should open for the office network and one country only;
- a proxy sends `*.example.com` one way, private addresses another, and the rest
  a third;
- users of your service write their own allowlists and denylists, and a mistake
  must come back with its line number;
- you have rule lists in the usual `geoip:` and `geosite:` notation, with the
  `geoip.dat` and `geosite.dat` files they refer to.

It is not a firewall: it answers a question, and your program acts on it. It does
not resolve names, and it comes without geodata, so you supply the files. For a
few fixed networks, a slice of `netip.Prefix` and a loop are enough.

What sets it apart from checking a list of prefixes and suffixes yourself:

- Addresses, ranges, domains, keywords, regular expressions, countries, AS
  numbers and ports in one list.
- Every decision can name the rule behind it: `denied by geoip:de`.
- Country lookups read only the entries that your rules use from a file of many
  megabytes, and lists share them.
- `Live` picks up new geodata files while the program runs. If a new file is
  broken, the old rules stay.
- Names are compared in one form: case, `xn--` spelling and old notations such as
  `0x7f.0.0.1` do not get past a denylist.
- Only the standard library.

```sh
go get github.com/djylb/geomatch
```

Requires Go 1.26.

## Match a list

```go
m, err := geomatch.Compile([]string{
	"10.0.0.0/8",
	"192.168.*",
	"domain:example.com",
	"*.internal.test",
	"geoip:private", // built in when no geoip.dat is configured
})
if err != nil {
	log.Fatal(err)
}
for _, addr := range []string{"10.1.2.3:22", "www.example.com:443", "internal.test", "db.internal.test", "172.16.0.1", "8.8.8.8"} {
	fmt.Println(addr, m.Match(addr))
}
// Output:
// 10.1.2.3:22 true
// www.example.com:443 true
// internal.test false
// db.internal.test true
// 172.16.0.1 true
// 8.8.8.8 false
```

For rules with geodata, name the files:
`geomatch.Compiler{GeoData: geomatch.NewGeoData(geomatch.GeoFiles{IP: "geoip.dat", Site: "geosite.dat"})}`.

## Choose a route

```go
r := geomatch.Router[string]{
	Routes: []geomatch.Route[string]{
		{Matcher: geomatch.MustCompile([]string{"keyword:ads"}), Target: "block"},
		{Matcher: geomatch.MustCompile([]string{"domain:example.cn", "10.0.0.0/8"}), Target: "direct"},
	},
	Default: "proxy",
}
for _, addr := range []string{"ads.example.cn", "www.example.cn:443", "10.1.2.3", "example.com"} {
	fmt.Println(addr, r.Find(addr))
}
// Output:
// ads.example.cn block by keyword:ads (route 0)
// www.example.cn:443 direct by domain:example.cn (route 1)
// 10.1.2.3 direct by 10.0.0.0/8 (route 1)
// example.com proxy by default
```

| You want | Use |
| --- | --- |
| Yes or no for one list | `Matcher` |
| An allowlist, a denylist, or both with exceptions | `Policy` |
| Rules of an administrator, then of a user, then of a device | `Levels` |
| A target for each address | `Router` |
| Many lookups by IP address with the same routes | `Router.FlattenIP` |
| Rules that follow changed geodata files | `Live` |
| Rules from users: fewer kinds, limits, no ports | `Compiler` |

## Good to know

- `example.com` without a kind is a keyword, as such lists usually mean it, and
  matches `notexample.com` too. Write `domain:example.com`, or set
  `Compiler.PlainDomain`.
- `Compile` skips a rule it cannot use and returns an error for it, and the
  `Matcher` holds the rest. Decide whether your program goes on with that.
- An IP rule never matches a name. To judge a name by where it leads, resolve it
  and call `MatchHostIP`.
- A rule with a port decides only when the query has one. Pass the port where you
  know it, and use `Policy{Allow: m}` for an allowlist, not a bare `Matcher`.
- Replace a geodata file by renaming the new one over it, so that nobody reads
  half a file.

All [rules](https://pkg.go.dev/github.com/djylb/geomatch#pkg-overview) and the
rest are in the [API reference](https://pkg.go.dev/github.com/djylb/geomatch).

## License

[Apache-2.0](LICENSE)
