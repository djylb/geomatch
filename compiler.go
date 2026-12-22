package geomatch

import (
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// Compiler parses and compiles rules with settings: the geodata to read, the
// rule kinds and ext: files to allow, and limits, for example for rules that
// untrusted users write. The zero Compiler allows every rule kind, uses default input budgets,
// and reads no geodata, as the package's functions do. A Compiler may be
// used concurrently, and holds no state between calls.
//
// Rules that the settings do not allow are invalid: ParseRules rejects them
// as Compile does, so validating configuration catches them.
type Compiler struct {
	// GeoData reads geoip:, asn:, geosite: and ext: rules. Every Matcher compiled
	// with one GeoData shares the geodata entries compiled for it. Nil reads
	// no geodata: geoip:private uses the built-in ranges, ext: rules read
	// only absolute file names, and other geoip:, asn: and geosite: rules fail
	// with ErrNoGeoData.
	GeoData *GeoData
	// Limits bound the rules of one call; rules beyond them fail with
	// ErrLimit.
	Limits Limits
	// Kinds are the rule kinds allowed; the zero KindSet allows all. Other
	// rules fail with a *KindError, which is an ErrKindDisabled.
	Kinds KindSet
	// PlainDomain is the kind of a domain written without a kind, such as
	// example.com: RuleKeyword, the zero value, matches hosts containing
	// it, as rule lists usually mean it; RuleDomain matches it and its
	// subdomains; and RuleFull matches it exactly. With RuleDomain or
	// RuleFull, a leading dot, as in .example.com, means the subdomains
	// only. Rule.UnmarshalText and the package's functions read it as
	// RuleKeyword.
	PlainDomain RuleKind
	// ExtFiles is which files ext:, ext-ip: and ext-domain: rules may name.
	// The zero value, ExtAny, allows any; other rules fail with
	// ErrExtDenied. Relative names are looked up as GeoFiles.Dir tells.
	ExtFiles ExtAccess
	// NoPorts rejects rules that name ports, port: rules included, with
	// ErrPortsDisabled, for lists that match addresses whose port means
	// nothing, such as those of clients.
	NoPorts bool
}

// KindSet is a set of rule kinds. The zero KindSet stands for every kind.
type KindSet uint32

// Sets of rule kinds. RuleExt, whose kind depends on its file, and
// RulePort, which matches both, are in neither IPKinds nor DomainKinds.
const (
	// NoKinds disables every rule kind.
	NoKinds KindSet = 1 << 31
	// AllKinds holds every kind.
	AllKinds KindSet = 1<<(RulePort+1) - 1<<RuleIP
	// IPKinds holds the kinds that match IP addresses only, for rules about
	// addresses such as those of clients.
	IPKinds KindSet = 1<<RuleIP | 1<<RuleGeoIP | 1<<RuleASN
	// DomainKinds holds the kinds that match domain names only.
	DomainKinds KindSet = 1<<(RuleGeoSite+1) - 1<<RuleFull
	// GeoKinds holds the kinds that read geodata files: AllKinds &^ GeoKinds
	// leaves the rules that need no geodata.
	GeoKinds KindSet = 1<<RuleGeoIP | 1<<RuleASN | 1<<RuleGeoSite | 1<<RuleExt
)

// KindsOf returns the listed kinds. An empty list returns NoKinds.
func KindsOf(kinds ...RuleKind) KindSet {
	var s KindSet
	for _, k := range kinds {
		if k >= RuleIP && k <= RulePort {
			s |= 1 << k
		}
	}
	if s == 0 {
		return NoKinds
	}
	return s
}

// Without returns s without kinds, as in AllKinds.Without(RuleRegexp); the
// zero KindSet counts as AllKinds. Without returns NoKinds when the last
// kind is removed. A raw &^ that clears the last bit yields zero and
// enables all kinds. Use Without or NoKinds to disable all kinds.
func (s KindSet) Without(kinds ...RuleKind) KindSet {
	base := s
	if base == 0 {
		base = AllKinds
	}
	if left := base &^ KindsOf(kinds...); left != 0 {
		return left
	}
	return NoKinds
}

// String lists the kinds of s, as "ip, geoip"; the zero KindSet lists every
// kind.
func (s KindSet) String() string {
	var names []string
	for k := RuleIP; k <= RulePort; k++ {
		if s.Has(k) {
			names = append(names, k.String())
		}
	}
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

// Has reports whether s holds k; the zero KindSet holds every kind.
func (s KindSet) Has(k RuleKind) bool {
	if k < RuleIP || k > RulePort {
		return false
	}
	return s == 0 || s&(1<<k) != 0
}

// ExtAccess is which files ext:, ext-ip: and ext-domain: rules may name.
type ExtAccess uint8

// Ext file access.
const (
	// ExtAny allows any file.
	ExtAny ExtAccess = iota
	// ExtLocal allows relative names that stay within the directory they
	// are looked up in, as GeoFiles.Dir tells: no absolute path, volume name
	// or .. element. Without such a directory it allows none.
	ExtLocal
	// ExtNone allows no ext: rules, so that only the files of GeoData are
	// read.
	ExtNone
)

// check reports whether an ext: rule may name file, looked up among the
// files v.
func (a ExtAccess) check(file string, v view) error {
	switch a {
	case ExtAny:
		return nil
	case ExtLocal:
		if !localFile(file) {
			return fmt.Errorf("%w: %s is not a local name", ErrExtDenied, file)
		}
		if v.extDir(path.Dir, kindAny) == "" {
			return fmt.Errorf("%w: no directory for ext: files; set GeoFiles.Dir", ErrExtDenied)
		}
		return nil
	case ExtNone:
		return fmt.Errorf("%w: ext: rules are disabled", ErrExtDenied)
	default:
		return fmt.Errorf("%w: unknown ExtAccess %d", ErrExtDenied, a)
	}
}

// Limits bound the input and accepted rules of one ParseRules or Compile call.
type Limits struct {
	// MaxLines bounds input entries including comments and invalid rules. The first excess index is reported once. Zero uses one million lines.
	MaxLines int
	// MaxRules counts successful parses in ParseRules and successful rules
	// in Compile and CompileRules. Zero allows any count within MaxLines.
	MaxRules int
	// MaxRuleLen bounds the length of a rule in bytes, without surrounding
	// spaces. Zero uses 64 KiB.
	MaxRuleLen int
	// MaxRegexps bounds the number of regexp: rules, which cost every
	// query some time.
	MaxRegexps int
}

// ParseRule parses one rule, in the syntax the package documentation lists,
// without reading any geodata. It fails for an empty rule or a comment.
func ParseRule(s string) (Rule, error) { return Compiler{}.ParseRule(s) }

// ParseRules parses rules as Compile reads them, without reading any
// geodata, for example to check configuration: empty rules and comments are
// skipped, and so are invalid rules, which the returned error lists as a
// RuleErrors. Rules that parse may still fail to compile if their geodata
// cannot be read.
func ParseRules(rules []string) ([]Rule, error) { return Compiler{}.ParseRules(rules) }

// Compile compiles rules into a Matcher without geodata; Compiler.Compile
// reads geodata. The package documentation lists the syntax.
//
// Empty rules and comments, starting with # or ;, are skipped. Invalid rules,
// and rules whose geodata cannot be read, are skipped too: the returned error
// is then a RuleErrors, and the Matcher holds the other rules. Since Index is
// the position in rules, Compile(SplitLines(text)) reports errors by line,
// Index+1 being the line number.
func Compile(rules []string) (*Matcher, error) { return Compiler{}.Compile(rules) }

// MustCompile is Compile that panics if a rule is skipped, for rules fixed
// in a program.
func MustCompile(rules []string) *Matcher {
	m, err := Compile(rules)
	if err != nil {
		panic(err)
	}
	return m
}

// CompileRules is Compile for parsed rules, such as those ParseRules
// returns or a program builds. Each rule is checked and normalized as its
// String form would be.
func CompileRules(rules []Rule) (*Matcher, error) { return Compiler{}.CompileRules(rules) }

// ParseRule is the package's ParseRule with the settings of c. Its error is
// a *RuleError, as ParseRules gives for each rule, with Index 0.
func (c Compiler) ParseRule(s string) (Rule, error) {
	r, err := c.reader(c.GeoData.view()).read(s)
	if err != nil {
		return Rule{}, c.ruleError(0, s, err)
	}
	return r, nil
}

// ParseRules is the package's ParseRules with the settings of c.
func (c Compiler) ParseRules(rules []string) ([]Rule, error) {
	rd := c.reader(c.GeoData.view())
	var out []Rule
	if rules != nil {
		out = make([]Rule, 0)
	}
	var errs RuleErrors
	n, overflow := c.inputCount(len(rules))
	for i, s := range rules[:n] {
		r, err := rd.read(s)
		switch {
		case errors.Is(err, errNoRule):
		case err != nil:
			errs = append(errs, c.ruleError(i, s, err))
		default:
			out = append(out, r)
		}
	}
	if overflow != nil {
		errs = append(errs, overflow)
	}
	return out, errs.err()
}

// Normalize returns rules as ParseRules reads them, in their canonical
// spelling and without duplicates, in order, for example to save
// configuration as it will be compiled. Empty rules and comments are
// dropped, and invalid rules, which the error lists as ParseRules does.
func (c Compiler) Normalize(rules []string) ([]string, error) {
	if rules == nil {
		return nil, nil
	}
	parsed, err := c.ParseRules(rules)
	out := make([]string, 0, len(parsed))
	seen := make(map[string]bool, len(parsed))
	for _, r := range parsed {
		if s := r.String(); !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out, err
}

// Compile is the package's Compile with the settings of c.
func (c Compiler) Compile(rules []string) (*Matcher, error) {
	return c.compile(len(rules), func(rd *ruleReader, i int) (string, Rule, error) {
		r, err := rd.read(rules[i])
		return rules[i], r, err
	}, false, nil)
}

// CompileRules is the package's CompileRules with the settings of c.
func (c Compiler) CompileRules(rules []Rule) (*Matcher, error) {
	return c.compile(len(rules), func(rd *ruleReader, i int) (string, Rule, error) {
		return rd.structured(rules[i])
	}, true, nil)
}

func (rd *ruleReader) structured(rule Rule) (string, Rule, error) {
	text, err := rd.spelling(rule)
	if err != nil {
		return "", Rule{}, err
	}
	r, err := rd.readRule(rule, text)
	return text, r, err
}

func (rd *ruleReader) spelling(rule Rule) (string, error) {
	if err := rd.sizeRule(rule); err != nil {
		return "", err
	}
	text := rule.String()
	if len(text) > rd.c.Limits.ruleLen() {
		return "", errRuleLimit
	}
	return text, nil
}

// compile compiles n rules, rule i read by read. Empty rules and comments
// are skipped as written text, but are errors for parsed rules, whose
// errors quote them as String writes them.
func (c Compiler) compile(n int, read func(*ruleReader, int) (string, Rule, error), parsed bool, requiredPrivate map[string]bool) (*Matcher, error) {
	n, overflow := c.inputCount(n)
	b := newBuilder(c.GeoData)
	b.view.access = c.ExtFiles
	b.view.batch = &fileBatch{opened: make(map[fileKey]openedFile), requiredPrivate: requiredPrivate}
	defer b.view.batch.close()
	// One probe per rule, sized once: growing a large list by append
	// copies it again and again.
	capacity := n
	if lim := c.Limits.MaxRules; lim > 0 {
		capacity = min(capacity, lim)
	}
	b.probes = make([]probe, 0, capacity)
	rd := c.reader(b.view)
	var errs RuleErrors
	for i := range n {
		s, r, err := read(rd, i)
		if !parsed {
			if errors.Is(err, errNoRule) {
				continue
			}
		}
		if err == nil {
			err = b.add(r, rd.regexp)
			if err != nil {
				rd.rules--
				if r.Kind == RuleRegexp {
					rd.regexps--
				}
			}
		}
		if err != nil {
			errs = append(errs, c.ruleError(i, s, err))
		}
	}
	if len(b.probes) < cap(b.probes)/2 {
		// Mostly comments or skipped rules: keep no room for them.
		b.probes = slices.Clone(b.probes)
	}
	if overflow != nil {
		errs = append(errs, overflow)
	}
	m := b.finish()
	m.incomplete = len(errs) != 0
	return m, errs.err()
}

// ruleReader parses the rules of one call, counting them for the limits.
type ruleReader struct {
	c              *Compiler
	regexp         *hostRegexp // compiled expression of the current input
	plainErr       error       // of an invalid Compiler.PlainDomain
	view           view
	rules, regexps int
	plain          RuleKind // the kind of plain domains
}

func (c Compiler) reader(v view) *ruleReader {
	rd := &ruleReader{c: &c, view: v, plain: c.PlainDomain}
	switch rd.plain {
	case 0:
		rd.plain = RuleKeyword
	case RuleKeyword, RuleDomain, RuleFull:
	default:
		rd.plainErr = fmt.Errorf("%w: Compiler.PlainDomain is %v, not keyword, domain or full", ErrInvalidRule, rd.plain)
	}
	return rd
}

// read parses s and checks it against the settings. Its errors are
// ErrInvalidRule, or errNoRule for an empty rule or a comment.
func (rd *ruleReader) read(s string) (Rule, error) {
	originalLen := len(s)
	s = trimRule(s)
	if isComment(s) {
		return Rule{}, errNoRule
	}
	lim := &rd.c.Limits
	if lim.MaxRules > 0 && rd.rules >= lim.MaxRules {
		return Rule{}, fmt.Errorf("%w: more than %d rules", errRuleLimit, lim.MaxRules)
	}

	maxLen := lim.ruleLen()
	if n := len(s); n > maxLen {
		return Rule{}, ruleLengthError(n, maxLen)
	}
	if rd.plainErr != nil {
		return Rule{}, rd.plainErr
	}
	if len(s) != originalLen {
		s = strings.Clone(s)
	}
	r, err := parseRule(s, rd.plain)
	if err != nil {
		return Rule{}, withClass(err, ErrInvalidRule)
	}
	return r, rd.accept(r)
}

// readRule checks a parsed rule as read does its String form, which reads
// as the same rule; it rejects first what String could not write so.
func (rd *ruleReader) readRule(r Rule, text string) (Rule, error) {
	if err := r.validateFields(); err != nil {
		return Rule{}, withClass(err, ErrInvalidRule)
	}
	if err := checkPlainText(r, len(r.Ports) > 0); err != nil {
		return Rule{}, withClass(err, ErrInvalidRule)
	}
	parsed, err := rd.read(text)
	if err == nil && (parsed.Plain != r.Plain || !r.Plain && parsed.Kind != r.Kind) {
		rd.rules--
		return Rule{}, fmt.Errorf("%w: ambiguous rule spelling", ErrInvalidRule)
	}
	return parsed, err
}

func (r Rule) validateFields() error {
	geo := r.Kind == RuleExt || r.Kind == RuleGeoIP || r.Kind == RuleGeoSite
	domain := r.Kind >= RuleFull && r.Kind <= RuleDotless
	switch {
	case r.Kind < RuleIP || r.Kind > RulePort:
		return fmt.Errorf("unknown kind %d", r.Kind)
	case r.Prefix.IsValid() != (r.Kind == RuleIP):
		return errors.New("invalid prefix for rule kind")
	case r.Last.IsValid() && (r.Kind != RuleIP || !r.Prefix.IsSingleIP()):
		return errors.New("an address range that does not start at an address")
	case !domain && r.Value != "":
		return errors.New("value on a non-domain rule")
	case (r.Kind == RuleASN) != (r.ASN != 0):
		return errors.New("invalid AS number for rule kind")
	case r.Kind == RuleASN && (r.File != "" || r.Code != "" || len(r.Attrs) > 0):
		return errors.New("geodata fields on an asn rule")
	case !geo && r.Kind != RuleASN && (r.File != "" || r.Code != "" || len(r.Attrs) > 0 || r.Negate):
		return errors.New("geodata fields on another rule kind")
	case r.Negate && r.Kind == RuleGeoSite || len(r.Attrs) > 0 && (r.Kind == RuleGeoIP || r.Negate):
		return errors.New("incompatible geodata fields")
	case strings.ContainsAny(r.Code, "@:："):
		return errors.New("delimiter in geodata code")
	case len(r.Ports) > 0 && !portsAllowed(&r):
		return fmt.Errorf("ports on a %v rule", ruleKindText(&r))
	case r.Plain && (r.Kind < RuleFull || r.Kind > RuleKeyword):
		return errors.New("invalid plain rule kind")
	case domain && r.Kind != RuleRegexp && strings.ContainsAny(r.Value, ":："):
		return errors.New("port delimiter in value")
	case r.Plain:
		if _, err := domainValue(strings.TrimPrefix(r.Value, ".")); err != nil {
			return err
		}
	}
	if !r.Plain && (r.Kind == RuleFull || r.Kind == RuleDomain || r.Kind == RuleSubdomain) {
		if _, err := domainValue(r.Value); err != nil {
			return err
		}
	}
	if geo && r.Kind != RuleGeoSite {
		if err := checkGeoCode(r.Code); err != nil {
			return err
		}
	}
	if strings.Contains(r.File, "：") || strings.Contains(r.Value, "：") {
		return errors.New("full-width delimiter in field")
	}
	for _, a := range r.Attrs {
		if strings.ContainsAny(a, "@:：") {
			return errors.New("delimiter in attribute")
		}
	}
	return nil
}

// ruleKindText names the kind of r as its text starts.
func ruleKindText(r *Rule) string {
	switch {
	case r.Kind == RuleGeoIP && r.File != "":
		return textExtIP
	case r.Kind == RuleGeoSite && r.File != "":
		return textExtDomain
	}
	return r.Kind.String()
}

// accept checks a rule that parsed against the settings and counts it.
func (rd *ruleReader) accept(r Rule) error {
	c, lim := rd.c, &rd.c.Limits
	if !c.Kinds.Has(r.Kind) {
		return &KindError{Kind: r.Kind, Allowed: c.Kinds}
	}
	if c.NoPorts && len(r.Ports) > 0 {
		return ErrPortsDisabled
	}
	if r.File != "" {
		if err := c.ExtFiles.check(r.File, rd.view); err != nil {
			return withClass(err, errFileDependency)
		}
	}
	if r.Kind == RuleRegexp {
		if lim.MaxRegexps > 0 && rd.regexps >= lim.MaxRegexps {
			return fmt.Errorf("%w: more than %d regexp: rules", errRuleLimit, lim.MaxRegexps)
		}
		re, err := parseHostRegexp(r.Value, rd.view.batch != nil)
		if err != nil {
			return withClass(err, ErrInvalidRule)
		}
		rd.regexp = re
		rd.regexps++
	}
	rd.rules++
	return nil
}

// localFile reports whether name stays within the directory it is looked up
// in on every operating system: relative, without .. elements, and without
// a volume name, taking backslashes for separators.
func localFile(name string) bool {
	slashed := strings.ReplaceAll(name, `\`, "/")
	return !slices.Contains(strings.Split(slashed, "/"), "..") && !strings.Contains(name, ":") && filepath.IsLocal(name) && filepath.IsLocal(slashed)
}

// Avoid retaining an oversized input (including discarded surrounding space)
// through its diagnostic. Oversized rules have an empty spelling.
func (c Compiler) ruleError(i int, s string, err error) *RuleError {
	s = trimRule(s)
	if len(s) > c.Limits.ruleLen() {
		s = ""
	}
	return &RuleError{Index: i, Rule: strings.Clone(s), Err: err}
}

func (c Compiler) inputCount(n int) (int, *RuleError) {
	maxLines := c.Limits.MaxLines
	if maxLines <= 0 {
		maxLines = 1_000_000
	}
	if n > maxLines {
		return maxLines, &RuleError{Index: maxLines, Err: fmt.Errorf("%w: more than %d input lines", errRuleLimit, maxLines)}
	}
	return n, nil
}

func (l Limits) ruleLen() int {
	if l.MaxRuleLen > 0 {
		return l.MaxRuleLen
	}
	return 64 << 10
}

func ruleLengthError(n, limit int) error {
	return fmt.Errorf("%w: %d bytes, more than %d", errRuleLimit, n, limit)
}

// sizeRule bounds allocations needed to format a structured input. The final
// spelling is checked by read, including separators and numeric ports.
func (rd *ruleReader) sizeRule(r Rule) error {
	budget := rd.c.Limits.ruleLen()
	if rd.c.Limits.MaxRules > 0 && rd.rules >= rd.c.Limits.MaxRules {
		return errRuleLimit
	}
	if len(r.Ports) > budget || len(r.Attrs) > budget {
		return errRuleLimit
	}
	for _, v := range []string{r.Value, r.File, r.Code, r.Last.Zone()} {
		if len(v) > budget {
			return errRuleLimit
		}
		budget -= len(v)
	}
	for _, v := range r.Attrs {
		if len(v) > budget {
			return errRuleLimit
		}
		budget -= len(v)
	}
	return nil
}
