# geomatch

Match IP addresses and domain names against routing rules, including
`geoip:` and `geosite:` rules backed by `geoip.dat` and `geosite.dat` files,
for access control and traffic routing in Go.

- No dependencies beyond the standard library, and builds on every Go port.
- Rules compile into a `Matcher` safe for concurrent use; queries of lowercase
  hosts do not allocate.
- Geodata files are indexed on first use, so a rule reads only its own entry
  of a file of tens of megabytes, and a `Live` picks up files updated while
  the program runs.
- Matchers compiled with one `GeoData` share each compiled `geoip:` and
  `geosite:` entry, so many policies that use `geosite:cn` hold it once.
- Geodata can come from the file system or any `fs.FS`, such as an
  `embed.FS`.

## Install

```bash
go get github.com/djylb/geomatch
```

## Usage

```go
var compiler = geomatch.Compiler{
	GeoData: geomatch.NewGeoData(geomatch.GeoFiles{IP: "geoip.dat", Site: "geosite.dat"}),
}

func newMatcher() *geomatch.Matcher {
	m, err := compiler.Compile([]string{
		"geoip:cn",
		"geosite:cn",
		"10.0.0.0/8",
		"domain:example.com",
	})
	if err != nil {
		// Invalid rules, or rules whose geodata could not be read, were
		// skipped; m holds the others. err is a geomatch.RuleErrors with
		// the index of each.
		log.Print(err)
	}
	return m
}

func route(m *geomatch.Matcher, target string) string {
	if m.Match(target) { // "www.example.com:443", "10.1.2.3", "https://host/path"
		return "direct"
	}
	return "proxy"
}
```

`geomatch.Compile` compiles rules without geodata, and `MustCompile` panics
on an invalid rule, for rules fixed in a program.

Rules are written as common routing rule lists write them, so such lists
work as they are. Mind that a domain written without a kind, such as
`example.com`, is a keyword: it matches every host that contains the text,
`notexample.com` and `example.com.evil.net` too. Write `domain:example.com`
for the domain and its subdomains, or set `Compiler.PlainDomain` for rules
that your users write; see [Restricting rules](#restricting-rules).

Every query comes in these forms, by what the caller holds. `Levels` have the
methods of `Policy`, and a `Router` has `Route…` and, with the rule, `Find…`
in the same forms:

| Input                                  | `Matcher`         | `Matcher`, with the rule | `Policy`           | `Policy`, with the rule |
|----------------------------------------|-------------------|--------------------------|--------------------|-------------------------|
| address, `host:port` or URL (`string`) | `Match`           | `Find`                   | `Allows`           | `Decide`                |
| `netip.Addr`                           | `MatchIP`         | `FindIP`                 | `AllowsIP`         | `DecideIP`              |
| domain name, never read as an IP       | `MatchDomain`     | `FindDomain`             | `AllowsDomain`     | `DecideDomain`          |
| domain name and port                   | `MatchDomainPort` | `FindDomainPort`         | `AllowsDomainPort` | `DecideDomainPort`      |
| `net.Addr`, such as a `RemoteAddr`     | `MatchNetAddr`    | `FindNetAddr`            | `AllowsNetAddr`    | `DecideNetAddr`         |
| domain name and the IP it resolved to  | `MatchHostIP`     | `FindHostIP`             | `AllowsHostIP`     | `DecideHostIP`          |
| address and port (`netip.AddrPort`)    | `MatchAddrPort`   | `FindAddrPort`           | `AllowsAddrPort`   | `DecideAddrPort`        |

`net.Addr` values are matched without formatting them. `MatchHostIP` matches
if either the name or the address does, so that an allowlist of `geoip:`
rules allows a host by where it resolves. `HostOf` extracts the host that
`Match` uses from an address or URL, ending it at a backslash as browsers do.
Names are matched in their ASCII form, as TLS, DNS and geosite files hold
them: internationalized names in queries, in the domains of `full:`, `domain:`
and `*` rules, and in the corresponding geosite entries and keyword labels, are
converted to their `xn--` form, with full-width dots read as dots. Keywords
preserve leading and trailing dots.
Text `regexp:` patterns must be ASCII. A host in the
legacy forms of IPv4 that system resolvers accept, such as `127.1`,
`2130706433` or `0x7f.0.0.1`, is matched as the address it stands for, so that
a denylist of addresses cannot be passed by spelling one differently.

### Allowing and denying

A `Policy` allows or denies addresses by an allowlist, a denylist, or both.
`Decide` also reports the rule that decided, and a `Decision` prints as
`denied by geoip:cn`, for logs:

```go
denylist := geomatch.Policy{Deny: blocked}
allowlist := geomatch.Policy{Allow: trusted}
denyWins := geomatch.Policy{Allow: trusted, Deny: blocked}
allowWins := geomatch.Policy{Allow: exceptions, Deny: blocked, Priority: geomatch.AllowFirst}

if d := denylist.DecideNetAddr(conn.RemoteAddr()); !d.Allowed {
	log.Printf("%v %v", conn.RemoteAddr(), d) // "192.0.2.7:51234 denied by geoip:cn"
}
```

| Lists                     | only on Allow | only on Deny | on both | on neither |
|---------------------------|---------------|--------------|---------|------------|
| `Allow`                   | allowed       |              |         | denied     |
| `Deny`                    |               | denied       |         | allowed    |
| both, `DenyFirst` (zero)  | allowed       | denied       | denied  | denied     |
| both, `AllowFirst`        | allowed       | denied       | allowed | allowed    |
| neither (zero `Policy`)   |               |              |         | allowed    |

`Allow` and `Deny` take any `MatcherSource`: a `*Matcher`, a `*Live`, an
`*IPSet`, a set of prefixes that changes while it is used, such as the
addresses that clients register at run time, or a type of your own whose
`Matcher` method returns the current rules.

`Find` returns a `RuleView`. Use `String()` for the canonical spelling or
`Copy()` for an editable `Rule`. `Decision.Rule` and `Routed.Rule` use the same
view. JSON for a matched decision or route keeps the canonical rule string.
Decode saved records directly into `Decision` or `Routed[T]` with
`json.Unmarshal`. Decoding uses the default rule parser, including its length
limit and plain-domain kind.

`HasIPRules` and `HasDomainRules`, on a `Policy`, `Levels` or `Matcher`,
tell whether rules of that kind exist, so that a program resolves a host's
address for `AllowsHostIP` only when an IP rule could change the answer:

```go
ip := netip.Addr{}
if levels.HasIPRules() {
	ip = resolve(host)
}
allowed := levels.AllowsHostIP(host, ip)
```

So a denylist with exceptions is `Deny` and `Allow` with `AllowFirst`, and an
allowlist with exceptions `Allow` and `Deny` with `DenyFirst`. Only a nil
list is not set: leave the list nil when configuration has none. Any
`Matcher` is a set list, also one whose rules were all skipped, rejected or
filtered out by `ParseRules`, so that an allowlist of rules that fail allows
nothing. Either list may be a `Live`, which the policy follows as geodata
changes.

`Mode` (`ModeOff`, `ModeAllowlist`, `ModeDenylist`) and `Priority`
(`DenyFirst`, `AllowFirst`) read and write their names in configuration
files, as `Rule` does its text. `Mode` also reads `whitelist`, `blacklist`,
`allow`, `deny` and the numbers `0` to `2`, and `Mode.Policy` makes the
policy of a mode and its rules, an allowlist without rules allowing nothing:

```go
type ACL struct {
	Mode  geomatch.Mode   `json:"mode"`  // "allowlist", "denylist" or "off"
	Rules []geomatch.Rule `json:"rules"` // ["geoip:cn", "domain:example.com"]
}

func (acl ACL) Policy() (geomatch.Policy, error) {
	m, err := compiler.CompileRules(acl.Rules)
	// Even with err, m holds the rules that compiled, and an allowlist of
	// none allows nothing.
	return acl.Mode.Policy(m), err
}

type Lists struct {
	Allow    []geomatch.Rule   `json:"allow"`
	Deny     []geomatch.Rule   `json:"deny"`
	Priority geomatch.Priority `json:"priority"` // "deny-first" (default) or "allow-first"
}

func (l Lists) Policy() (geomatch.Policy, error) {
	p := geomatch.Policy{Priority: l.Priority}
	var errs []error
	if l.Allow != nil { // a list that configuration lacks stays nil
		m, err := compiler.CompileRules(l.Allow)
		p.Allow, errs = m, append(errs, err)
	}
	if l.Deny != nil {
		m, err := compiler.CompileRules(l.Deny)
		p.Deny, errs = m, append(errs, err)
	}
	return p, errors.Join(errs...)
}
```

### Levels

`Levels` apply policies of several levels, such as global, per-user,
per-client and per-resource ones, in one of two ways:

- By default, every level must allow, so a level can only narrow what those
  before it allow: an administrator's global denylist binds every user.
- With `FirstMatch` the first level whose rules match decides, overriding the
  levels after it either way. List the levels most authoritative first, or
  most specific first for settings that override general ones. Addresses
  that no level's rules match are allowed, or denied with `DenyUnmatched`.
  A level's `Allow` then allows what it matches and leaves the rest to the
  next levels rather than denying it: a user level of `Allow: full:a.com`
  does not deny `b.com`.

A level that is not set, the zero `Policy`, changes nothing either way.
`Decision.Level` tells which level decided, and a `Policy` with a `Name`
names itself in its `Decision` and the `Decision`'s text:

```go
user := geomatch.Policy{Name: "user 7", Deny: userRules}
levels := geomatch.Levels{Policies: []geomatch.Policy{global, user, client, tunnel}}
if d := levels.DecideNetAddr(conn.RemoteAddr()); !d.Allowed {
	log.Printf("%v %v", conn.RemoteAddr(), d) // "192.0.2.7:51234 denied by geoip:cn (user 7)"
}
```

### Routing

A `Router` maps addresses to targets by ordered routes: the first route that
matches decides, and `Default` applies when none does. It routes traffic, and
with `bool` targets it is an access list in any order of priority:

```go
router := geomatch.Router[string]{
	Routes: []geomatch.Route[string]{
		{Matcher: ads, Target: "block"},
		{Matcher: china, Target: "direct"},
	},
	Default: "proxy",
}
outbound := router.Route(addr)
log.Print(router.Find(addr)) // "direct by geosite:cn (route 1)"
```

In short:

| Need                                                  | Use                                 |
|-------------------------------------------------------|-------------------------------------|
| an allowlist, a denylist, or both with exceptions     | `Policy`                            |
| levels that must all allow, later ones only narrowing | `Levels`                            |
| levels where the first whose rules match decides      | `Levels` with `FirstMatch`          |
| a target per address, or rules in any priority order  | `Router[T]`                         |
| any of these following geodata as it changes         | `Live` in place of a `Matcher`      |

### Address tables

Use `Router.FlattenIP` when many IP queries share the same routes. The result
is an immutable `IPTable[T]`. Its `RouteIP` and `FindIP` use one binary search in
the IPv4 or IPv6 table. The first matching route wins, and `FindIP` identifies
the first matching rule within it. As with `Router.FindIP`, a rule requiring
a port or domain cannot win. Keep using the router for queries with ports
or names.

```go
var current atomic.Pointer[geomatch.IPTable[string]]

if err := router.PublishIP(&current); err != nil {
    return err
}
```

Serialize updates and call `PublishIP` after changing rules or refreshing
sources. Rules and their data take effect as one generation. Even one
skipped rule in any route rejects the entire table. A failed publication
leaves the previous table in place. Use `errors.Is` on the error from
`FlattenIP` or `PublishIP` to decide what to do.

- For `geomatch.ErrSkippedRules`, inspect the compiler errors or `Live.Err()`,
  correct the rules or missing data and compile again.
- For `geomatch.ErrStaleGeoData`, refresh the affected `Live` sources or
  recompile the matchers, then retry publication.

Before the first successful publication, `current.Load()` returns nil.
A nil table returns the zero target, an unmatched decision with index -1
and no prefixes. Publish before serving traffic if the configured default
must apply. Load once to use the same generation for lookup and prefix
selection.

```go
table := current.Load()
decision := table.FindIP(ip)
prefixes := table.Prefixes(func(d geomatch.Routed[string]) bool {
    return d.Target == "direct" && d.Rule.Kind() == geomatch.RuleGeoIP
})
```

This selects only addresses won by a matching GeoIP rule. Earlier exceptions
are already removed. Adjacent selections merge before conversion to CIDR.
The default is excluded even when it has the selected target. Pass nil to
select every matched address. Unmap IPv4-mapped addresses before checking
prefix membership.

Table storage grows with rule boundaries. Each change stores an address
and a rule index, including a change back to the default. Rule views keep
the source probes alive. Domain sets store names, lengths and match flags
together, with one hash table of offsets. Lookups compare the full text
to resolve collisions.

### Geodata

```go
//go:embed geo/geoip.dat geo/geosite.dat
var geoFiles embed.FS

var geo = geomatch.NewGeoData(geomatch.GeoFiles{FS: geoFiles, IP: "geo/geoip.dat", Site: "geo/geosite.dat"})
```

Use one `GeoData` for the program, so that its compiled entries are shared.
Without `FS`, the files are read from the operating system. A file updated in
place or replaced is indexed again the next time a rule needs it; compile the
rules again to pick up new data, which reuses everything compiled from files
that did not change. `Matcher.Stale` reports when a file it was compiled
from changed or appeared, and `Matcher.Sources` lists those files.
`GeoData.SetFiles` changes the files while the program runs, such as when
configuration is reloaded; Matchers of the old files then report `Stale`.
`GeoData.Check` checks the currently tracked files and returns their generation.
`GeoLimits.MaxFiles` bounds the tracked indexes. Eviction advances the
generation and stops tracking that file until it is indexed again. A bounded
set of failed opens is also checked for recovery. `GeoData.LoadIP`, `LoadSite`,
`IPCodes`,
`SiteCodes` and `SiteAttrs` read the files directly, for example to list the
categories and attributes a geosite file offers; they name files as `ext:`
rules do.

For diagnostics, `geo.IPCategories("", ip)` and
`geo.SiteCategories("", host)` list all matching codes in the respective
files, including categories absent from the router. The first argument
can also name a file as in `IPCodes` or `SiteCodes`. Keep both calls off the per-flow routing path.
They may read the entire file and return an error if any entry fails to load. Use
`ASNTable.Lookup` for the originating AS number and `FindIP` or
`FindDomain` for the actual routing decision.

### Countries

Call `geo.Countries()` once per load of `GeoFiles.IP` and share the immutable
table across requests. Calling it again after file replacement returns a new
table. Only two ASCII letters count as a country code. Named and inverse
lists are ignored. The longest prefix wins, then the alphabetically first
code. Lookup ignores zones, treats mapped addresses as IPv4 and returns
`false` for invalid or unmatched addresses.

```go
countries, err := geo.Countries()
if err != nil {
	return err
}
if code, ok := countries.Lookup(ip); ok {
	fmt.Println(code)
}
```

### AS numbers

`GeoFiles.ASN` names a text file of address blocks and the AS numbers that
originate them, one block per line as a prefix or a first and last address,
then the AS number (`192.0.2.0/24,64500,Example`). `GeoData.ASN` reads it into
an `ASNTable`, again only when the file changed, and `ASNTable.Lookup` returns
the AS number of the most specific block holding an address, and
`ASNTable.Prefixes` the CIDR prefixes an AS number originates (to hand an
`asn:` rule to a matcher that does not read the file). `ASNTable.Name`
returns the name the file gives an AS number (the field after the number;
quoted fields may hold commas). `ReadASN` reads a table
from any reader.
`ASNTable.Entries` iterates the effective address ranges and their AS numbers.

All `asn:` rules in one compilation use the same table or read error. A new
compilation checks the file again, so replacing it cannot mix versions
within one Matcher.

An `asn:13335` rule (also `asn:AS13335`, and `asn:!13335` for the addresses
outside) matches the addresses that the file maps to that AS number. It is an
address rule like `geoip:`: names match it only once resolved. Without an ASN
file, with a missing or malformed one, or when the file maps no address to the
number, the rule is skipped and named as a `geoip:` rule without its geodata
is, with an `ErrGeoData` cause (`ErrNoGeoData`, `ErrCodeNotFound`); a `Live`
compiles it again when the file appears or changes.

```go
geo := geomatch.NewGeoData(geomatch.GeoFiles{ASN: "asn.csv"})
if tab, err := geo.ASN(); err == nil {
	asn, ok := tab.Lookup(netip.MustParseAddr("192.0.2.1"))
	_, _ = asn, ok
}
```

### Updating geodata while running

A `Live` holds rules and their `Matcher`, and compiles them again when their
geodata files change, so that a running program picks up new data without
restarting. Queries take the current `Matcher` without locking, and a new one
replaces it whole, so no query mixes old and new data:

```go
live, err := geomatch.NewLive(compiler, rules)
if err != nil {
	log.Print(err) // rules skipped; live holds the others
}
go live.Watch(ctx, time.Minute, func(replaced bool, err error) {
	log.Printf("geodata reloaded: %v, %v", replaced, err)
})

live.Matcher().Match(addr)

// A Policy over a Live follows its Matcher by itself.
p := geomatch.ModeAllowlist.Policy(live)
p.Allows(addr)
```

`Refresh` checks once, for programs that know when files change, and
`Update` replaces the rules; `NewLiveRules` and `UpdateRules` take parsed
rules. `Update` compiles the whole list, also to change one rule, since the
rules are merged into shared sets that a change rebuilds anyway; its cost is
linear in the number of rules. A program with many `Live`s on one `GeoData`, such as one for each
user, refreshes them all with one goroutine, which looks at each file once
per round and recompiles only the `Live`s whose files changed; a `Live` the
program drops leaves it by itself. `Live.SetTag` names a `Live` for the
report, and each broken file is reported once however many `Live`s it
broke:

```go
go geo.WatchLives(ctx, time.Minute, func(r geomatch.RefreshResult) {
	for _, err := range r.Errors {
		log.Printf("geodata: %v (kept the rules of %d lists)", err, len(r.Failed))
	}
})
```

If new geodata breaks a rule that compiled before, such as a file removed or
replaced by a broken one, `Live` keeps the previous `Matcher` and reports the
error, which `Live.RefreshErr` returns for health checks, and tries again
once the files change. Replace a file by renaming a
new one over it rather than writing it in place, so that compilation never
reads a partially written file.

### Ports

**Migration.** Rules that name a port now match that port only, and rules
with ports decide only queries that carry a port:

- A deny rule `10.0.0.5:22` used to deny the whole host; it now denies port
  22 only. Write `10.0.0.5` to deny every port.
- Queries without a port, such as `AllowsIP` or a bare host, are not
  restricted by rules with ports: a deny rule with ports does not match them.
- `Allow: *:443`, like any allow rule with ports, admits queries without a
  port. Pass the port, as with `AllowsAddrPort`, wherever it is known.
- A bare `Matcher` matches a query whose port cannot be read, such as
  `example.com:+22`, by address, so that a denylist fails closed; used as an
  allowlist it would then admit it. Use a `Policy` with `Allow`, which reads
  such ports the other way round.

Rules may name ports, address ranges, and ports of every address:

```go
m, err := compiler.Compile([]string{
	"example.com:443",
	"10.0.0.0/8:22,3389",
	"[2001:db8::/32]:1000-2000",
	"10.0.0.1-10.0.0.50",
	"geoip:cn:25",
	"*:8000-9000",
})
m.Match("example.com:443")                                 // true
m.MatchAddrPort(netip.MustParseAddrPort("10.1.2.3:3389")) // true
```

A rule without ports matches every port. A query is matched by its port when
it has one: the port of a `host:port` or `[IPv6]:port` string, of a URL,
written or the default of `http`, `https`, `ws`, `wss` and `ftp`, of a
`*net.TCPAddr` or `*net.UDPAddr`, of a `netip.AddrPort`, and the port given
with a domain name to `MatchDomainPort` and its kin. Queries without
a port, such as a bare host, a `netip.Addr` or a `*net.IPAddr`, leave the
port open, so that a program that checks addresses only is not denied by
port rules; a port that cannot be read, such as `host:https`, is denied
either way:

| Rule with ports in          | query port in the rule's | other port | no port   | port that cannot be read |
|-----------------------------|--------------------------|------------|-----------|--------------------------|
| `Matcher`, `Router`, `Deny` | matches                  | no match   | no match  | matches                  |
| `Allow` of a `Policy`       | matches                  | no match   | matches   | no match                 |

So a policy with `Allow: example.com:443` allows `example.com`, and reports
that rule from `Decide`, and one with `Allow: *:443` allows every address
without a port; pass the port wherever it is known. `HasPortRules`, on a
`Matcher`, `Policy` or `Levels`, tells whether a port could change an answer.

The syntax adds to that of the [rules table](#rules):

```
rule      = kind ":" value [":" ports]     ; full, domain, keyword, dotless
          | "geoip:" ["!"] code [":" ports]
          | "asn:" ["!"] ["AS"] number [":" ports]
          | "geosite:" code *("@" attr) [":" ports]
          | "regexp:" pattern               ; no ports: a pattern may hold ":"
          | ext-kind ":" file ":" code      ; ext, ext-ip, ext-domain: no ports
          | "*:" ports                      ; every address on the ports
          | "[" ip "]" [":" ports]          ; brackets for IPv6 with ports, allowed for IPv4
          | ip-no-brackets                  ; IPv6 without brackets never has ports
          | host [":" ports]                ; IPv4, CIDR, IPv4 range, 10.*, domain, *domain, *.domain, .domain
          | url                             ; scheme://host[:port]/…, //host[:port]/…
ip        = address | cidr | address "-" address   ; one family, first ≤ last
ports     = item *("," item)
item      = port | port "-" port            ; decimal 0–65535
```

Explicit port ranges are preserved for text and JSON round trips, including when
checking `NoPorts`.
Ports are sorted and merged, `0-65535` is no port condition but in `*:`, a
range that is one CIDR prefix is written as it, and `String` writes IPv6
with ports in brackets. A URL rule takes its written port only. `keyword:`
and `dotless:` text cannot hold `:`, and a domain named as a rule kind, such
as `geoip`, needs a kind when it has ports. Errors in ports and ranges are a
`*SyntaxError`, whose `Offset` is the byte in the rule where it failed:
`geomatch: rule "10.0.0.0/8:22,99999": at byte 14: port 99999 out of range`.
`Rule.Ports`, `Rule.Last`, the end of an address range, and `RulePort` write
and read themselves as text like other rules.

Earlier versions read the port of a rule such as `example.com:443` or
`[2001:db8::1]:443` and dropped it, and rejected address ranges; such rules
now match their port only.

### Restricting rules

A `Compiler` can restrict the rules it accepts, for example for rules that
untrusted users write. The zero `Compiler` accepts all rule kinds and limits
input to one million lines
and 64 KiB per trimmed rule. Common settings:

```go
// Rules about client addresses: domain rules could never match them, and
// a client's source port says nothing about the client.
clients := geomatch.Compiler{GeoData: geo, Kinds: geomatch.IPKinds, NoPorts: true}

// Rules that users write: no regular expressions, geodata files only from
// the geodata directory, and bounded in number and size.
users := geomatch.Compiler{
	GeoData:  geo,
	Kinds:    geomatch.AllKinds.Without(geomatch.RuleRegexp),
	ExtFiles: geomatch.ExtLocal, // ext: names within the geodata directory; ExtNone disables ext:
	Limits:   geomatch.Limits{MaxRules: 1000, MaxRuleLen: 256},
}

// A program without geodata, which should refuse geo rules up front rather
// than skip them when compiling.
plain := geomatch.Compiler{Kinds: geomatch.AllKinds &^ geomatch.GeoKinds}
```

`IPKinds`, `DomainKinds`, `GeoKinds` and `AllKinds` are sets of the kinds in
the [rules table](#rules); `KindsOf` builds others. Restricted rules are
invalid: `ParseRules` rejects them as `Compile` does, so validating
configuration catches them. Every skipped rule's error is an
`ErrInvalidRule`, a fault of the rule, or an `ErrGeoData`, a fault of the
geodata at hand, such as a missing file; `RuleErrors.Filter` picks either. Both
resource classes also report `ErrLimit` when a budget is exceeded.
`ParseRules` and `Normalize` preserve the distinction between a missing list and
an explicitly empty one, including when every input line is skipped. `NoKinds`
disables all kinds. Unknown numeric modes deny every address.

`Limits.MaxLines` bounds input lines, and `MaxRules` counts successful parses in
`ParseRules` and successful compilations in `Compile` and `CompileRules`.
`GeoFiles.Limits` bounds file, record and index bytes and the number of cached
files. With `ExtLocal`, OS opens stay inside the configured directory. A custom
file system must enforce its own directory boundary. On js/wasm, supply a
confined file system for local external rules.

A rule of a kind left out fails with a `*KindError`, which holds the kind
read and the kinds allowed, and says so: `keyword rules are not allowed here
(allowed: ip, geoip)`.

A domain written without a kind, such as `example.com`, matches hosts that
contain it, as rule lists usually mean it. That is the widest reading, so
`PlainDomain` can make it `domain:` (the domain and its subdomains) or
`full:` instead. Note that `*example.com` is `domain:example.com`, the domain
and its subdomains, not any name that ends in the text:

```go
users.PlainDomain = geomatch.RuleDomain // "example.com" is domain:example.com
```

A misspelt kind, such as `ful:example.com`, and an IP range that does not
parse, such as `1.1.1.1-1.1.1.300`, are invalid rather than read as
keywords.

### Parsed rules

`ParseRule` and `ParseRules`, or those of a `Compiler`, check rules without
reading any geodata, for example to validate configuration input, and return
them in a normal form whose `String` is the canonical spelling.
`Normalize` returns them as canonical text without duplicates, to save.
`CompileRules` compiles parsed or built rules, and `Matcher.Rules` returns
the rules of a `Matcher`. `ParseRule` fails with a `*RuleError`, and
`ParseRules` with a `RuleErrors` of them:

```go
// validate checks rules that users write against the restrictions of
// users, the Compiler that will compile them.
func validate(text string) error {
	_, err := users.ParseRules(geomatch.SplitLines(text))
	var errs geomatch.RuleErrors
	if errors.As(err, &errs) {
		e := errs[0]
		return fmt.Errorf("line %d: %q: %w", e.Index+1, e.Rule, e.Err)
	}
	return nil
}
```

`SplitLines` splits rule text, such as a file, into lines whose positions it
keeps, whether they end in `\n`, `\r\n` or `\r`, and drops a byte order
mark; rules are trimmed of spaces and a byte order mark however they were
split.

A `Rule` reads and writes itself as text, so configuration can hold
`[]geomatch.Rule`, checked as it is decoded, in JSON, YAML or any format that
uses `encoding.TextUnmarshaler`; the `Compiler`'s restrictions and
`PlainDomain` apply when `CompileRules` compiles them, as a domain written
without a kind stays so (`Rule.Plain`).

## Rules

| Rule                                    | Matches                                                       | Kind            |
|-----------------------------------------|---------------------------------------------------------------|-----------------|
| `192.0.2.1`, `2001:db8::1`              | the address                                                   | `RuleIP`        |
| `10.0.0.0/8`, `2001:db8::/32`           | the CIDR prefix                                               | `RuleIP`        |
| `10.0.0.1-10.0.0.50`                    | the addresses from the first to the last                      | `RuleIP`        |
| `10.*`, `192.168.*.*`                   | IPv4 addresses with those leading octets                      | `RuleIP`        |
| `geoip:cn`                              | an entry of the geoip file, `GeoFiles.IP`                     | `RuleGeoIP`     |
| `geoip:!cn`                             | every address outside that entry                              | `RuleGeoIP`     |
| `geoip:private`                         | private and special-use ranges, built in if the file lacks it | `RuleGeoIP`     |
| `ext-ip:file.dat:code`                  | an entry of another geoip file                                | `RuleGeoIP`     |
| `asn:13335`, `asn:AS13335`              | addresses the AS originates, per the file `GeoFiles.ASN`      | `RuleASN`       |
| `asn:!13335`                            | every address outside them                                    | `RuleASN`       |
| `full:example.com`                      | exactly `example.com`                                         | `RuleFull`      |
| `domain:example.com`, `*example.com`    | `example.com` and its subdomains                              | `RuleDomain`    |
| `*.example.com`                         | the subdomains of `example.com` only                          | `RuleSubdomain` |
| `keyword:ads`, `ads`                    | hosts containing the text (see `PlainDomain`)                 | `RuleKeyword`   |
| `regexp:^ads?\.`                        | hosts matching the regular expression, case-insensitively     | `RuleRegexp`    |
| `dotless:`, `dotless:intra`             | hosts without a dot, or those of them containing the text     | `RuleDotless`   |
| `geosite:google`                        | an entry of the geosite file, `GeoFiles.Site`                 | `RuleGeoSite`   |
| `geosite:google@cn@ads`                 | its domains having every listed attribute                     | `RuleGeoSite`   |
| `ext-domain:file.dat:code`              | an entry of another geosite file                              | `RuleGeoSite`   |
| `ext:file.dat:code`                     | an entry of either kind, told apart by the file's contents    | `RuleExt`       |
| `*:25`, `*:8000-9000`                   | every address on the ports                                    | `RulePort`      |

Rules but `regexp:` and `ext` ones may end in ports, as in `example.com:443`,
`10.0.0.0/8:22,3389` or `[2001:db8::/32]:1000-2000`; see [Ports](#ports).

Rule kinds and codes are case-insensitive, a full-width colon (`：`) is read as
a colon, hosts may be written as URLs, and lines starting with
`#` or `;` are comments. Relative file names of `ext` rules are looked up in
`GeoFiles.Dir`, or next to the default file of the rule's kind, or the other
one, or in the root of `FS`, never in the working directory. IP rules never
match domain names and domain rules never match IP addresses; IPv4-mapped
IPv6 addresses match as IPv4. `regexp:` matches regardless of case,
`dotless:` takes plain text without a dot, and an attribute after `@` must
not be empty. Domains of `full:`, `domain:` and `*` rules may be written as
internationalized names, which are converted to their `xn--` form; rules that
no host could match are invalid rather than silently dead: non-ASCII
`regexp:` text, and domains that are IPv4
addresses in a legacy form, such as `127.1`, which queries read as
addresses.
