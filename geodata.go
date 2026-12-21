package geomatch

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"weak"
)

// DomainType is the kind of a geosite entry.
type DomainType uint8

// Geosite entry kinds.
const (
	DomainKeyword DomainType = 0 // the value is a substring of the host
	DomainRegexp  DomainType = 1 // the value is a regular expression
	DomainRoot    DomainType = 2 // the host is the value or a subdomain of it
	DomainFull    DomainType = 3 // the host is exactly the value
)

// Domain is a geosite entry.
type Domain struct {
	// Value is lowercase, except for regular expressions, which match
	// regardless of case. The names of DomainRoot and DomainFull entries are
	// in the form that hosts match in: without a trailing dot, and with
	// internationalized labels in their xn-- form. Keywords also encode internationalized
	// labels and preserve leading and trailing dots.
	Value string
	// Attrs are the lowercase attribute keys, such as "cn" or "ads", that
	// geosite:code@attr rules select by.
	Attrs []string
	Type  DomainType
}

// GeoIP is a geoip entry.
type GeoIP struct {
	Prefixes []netip.Prefix
	// Inverse marks an entry that matches the addresses outside Prefixes
	// (reverse_match in the file).
	Inverse bool
}

// GeoData reads geoip.dat and geosite.dat files, protobuf GeoIPList and
// GeoSiteList messages, for the rules of a Compiler, and an AS number file
// (ASN). Opening a file indexes
// its entries by code, so a lookup reads only the entry it needs, and a file
// that changes on disk, or is replaced, is indexed again on the next lookup.
// A change is seen in the file's size, modification time or identity, so a
// file system without modification times, such as an embed.FS, is taken not
// to change in place with the same size.
//
// The entries compiled for rules are kept while a Matcher uses them, so that
// every Matcher compiled with the same GeoData shares them: many policies
// using geosite:cn hold it once, and entries that no Matcher uses any more
// go. Use one GeoData for the program, made by NewGeoData; SetFiles changes
// its files while it runs. The methods are safe for concurrent use. The zero
// GeoData has no files.
type GeoData struct {
	files      map[fileKey]*datFile
	tracked    map[fileKey]*fileVersion
	missing    map[fileKey]bool     // files that did not exist, for Check
	siteCombos weakCache[domainSet] // merged entries by comboKey
	ipCombos   weakCache[ipSet]
	asn        *asnCache // the table of the ASN file, read by ASN
	lives      liveList  // the Lives compiled with the GeoData, for RefreshLives
	cfg        GeoFiles
	cfgGen     uint64 // counts SetFiles
	gen        uint64 // counts SetFiles and changes seen in files
	mu         sync.Mutex
}

// GeoFiles are the files of a GeoData.
type GeoFiles struct {
	// FS, if set, holds the files, such as an embed.FS or an fs.FS of data
	// fetched at run time. The file paths are then slash-separated paths
	// within FS. Nil reads the operating system's files.
	// A custom FS must enforce the directory boundary of ExtLocal, including symlinks.
	FS fs.FS
	// IP is the geoip.dat file of geoip: rules.
	IP string
	// Site is the geosite.dat file of geosite: rules.
	Site string
	// ASN is the AS number file that ASN reads (see ASNTable).
	ASN string
	// Dir is where relative file names of ext: rules are looked up. Empty
	// means the directory of the default file of the rule's kind, or of the
	// other default file, or with FS the root of FS. Without any of them,
	// relative names cannot be read, never relative to the working
	// directory.
	Dir string
	// Limits bounds geodata reads and cache size. Zero fields use the defaults.
	Limits GeoLimits
}

// GeoLimits bounds resources used for untrusted files. Positive fields override defaults.
type GeoLimits struct {
	// MaxFileBytes defaults to 512 MiB. MaxRecordBytes defaults to 64 MiB.
	MaxFileBytes, MaxRecordBytes int64
	// MaxIndexBytes budgets code bytes and per-entry overhead, default 16 MiB.
	MaxIndexBytes int64
	// MaxFiles bounds cached indexes and open files per compile, default 256.
	MaxFiles int
}

func (l GeoLimits) defaults() GeoLimits {
	if l.MaxFileBytes <= 0 {
		l.MaxFileBytes = 512 << 20
	}
	if l.MaxRecordBytes <= 0 {
		l.MaxRecordBytes = 64 << 20
	}
	if l.MaxIndexBytes <= 0 {
		l.MaxIndexBytes = 16 << 20
	}
	if l.MaxFiles <= 0 {
		l.MaxFiles = 256
	}
	return l
}

type fileKey struct{ name, root string }

func (k fileKey) open(fsys fs.FS) (fs.File, error) {
	if fsys != nil {
		f, err := fsys.Open(fsPath(k.name))
		return f, k.openError(err)
	}
	if k.root != "" {
		if runtime.GOOS == "js" {
			return nil, fmt.Errorf("%w: ExtLocal on js requires a confined FS", ErrExtDenied)
		}
		rel, err := filepath.Rel(k.root, k.name)
		if err != nil {
			return nil, err
		}
		f, err := os.OpenInRoot(k.root, rel)
		return f, k.openError(err)
	}
	return os.Open(k.name)
}

func (k fileKey) openError(err error) error {
	if err != nil && k.root != "" && !errors.Is(err, fs.ErrNotExist) {
		return withClass(err, ErrExtDenied)
	}
	return err
}

// NewGeoData returns a GeoData that reads files.
func NewGeoData(files GeoFiles) *GeoData {
	return &GeoData{cfg: files.trimmed()}
}

func (f GeoFiles) trimmed() GeoFiles {
	f.IP, f.Site, f.ASN, f.Dir = strings.TrimSpace(f.IP), strings.TrimSpace(f.Site), strings.TrimSpace(f.ASN), strings.TrimSpace(f.Dir)
	return f
}

// Files returns the files of g; a nil g has none.
func (g *GeoData) Files() GeoFiles {
	if g == nil {
		return GeoFiles{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.cfg
}

// SetFiles replaces the files of g, such as when configuration changes
// while the program runs. Matchers already compiled keep their entries, and
// report Stale, so that a Live compiles its rules again from the new files.
func (g *GeoData) SetFiles(files GeoFiles) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.cfg = files.trimmed()
	g.cfgGen++
	g.tracked, g.missing = nil, nil
	g.resetLocked()
}

// Generation returns a number that grows whenever g sees its files change:
// SetFiles, index eviction, a changed or accessible file, and changes that Check
// finds. RefreshLives uses it to refresh only the Lives whose files may have
// changed.
func (g *GeoData) Generation() uint64 {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.gen
}

// Check checks currently tracked file versions and recent failed opens for
// changes and returns the generation. MaxFiles bounds the indexed files
// tracked. Eviction advances the generation and ends tracking of that file
// until it is indexed again.
func (g *GeoData) Check() uint64 {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	v := g.viewLocked()
	tracked := maps.Clone(g.tracked)
	missing := maps.Clone(g.missing)
	epoch := g.gen
	g.mu.Unlock()
	var changed, appeared []fileKey
	for k, info := range tracked {
		if fileChanged(v.cfg.FS, k, info) {
			changed = append(changed, k)
		}
	}
	for k := range missing {
		if fileChanged(v.cfg.FS, k, nil) {
			appeared = append(appeared, k)
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.gen != epoch {
		return g.gen
	}
	bump := false
	for _, k := range changed {
		delete(g.tracked, k)
		delete(g.files, k)
		bump = true
	}
	for _, k := range appeared {
		delete(g.missing, k)
		bump = true
	}
	if bump {
		g.gen++
	}
	return g.gen
}

// maxMissing bounds the files that Check looks for after they did not
// exist, which rules can name without limit.
const maxMissing = 1024

// fileBatch pins handles and errors for the lifetime of one compile.
type fileBatch struct {
	versions        map[string]*fileVersion
	opened          map[fileKey]openedFile
	requiredPrivate map[string]bool
	asn             *asnRead // one ASN version or failure for the whole compile
	handles         int
}

func (b *fileBatch) close() {
	for _, o := range b.opened {
		if o.handle != nil {
			_ = o.handle.Close()
		}
	}
}

type view struct {
	batch  *fileBatch
	cfg    GeoFiles
	cfgGen uint64
	access ExtAccess
}

func (g *GeoData) view() view {
	if g == nil {
		return view{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.viewLocked()
}

func (g *GeoData) viewLocked() view { return view{cfg: g.cfg, cfgGen: g.cfgGen} }

// geoIPSet is a compiled geoip entry.
type geoIPSet struct {
	set     *ipSet
	inverse bool // reverse_match
}

// Kinds of entry that load and compiled read.
const (
	kindIP = iota
	kindSite
	kindAny // whichever the record holds, for ext: rules
)

// LoadIP reads the entry for code, case-insensitive, of the geoip file
// named file as an ext-ip: rule names it, so relative to Dir as GeoFiles
// tells, or of the IP file when file is empty. The code PRIVATE falls back to
// the built-in private and special-use ranges when the file lacks it or
// is malformed. Access denials and resource limit errors are reported.
func (g *GeoData) LoadIP(file, code string) (GeoIP, error) {
	geo, _, err := g.load(file, code, kindIP)
	if privateFallback(kindIP, code, err) {
		return GeoIP{Prefixes: slices.Clone(privatePrefixes)}, nil
	}
	return geo, prefixed(err)
}

// LoadSite reads the entries for code, case-insensitive, of the geosite file
// named file as an ext-domain: rule names it, or of the site file when file
// is empty.
func (g *GeoData) LoadSite(file, code string) ([]Domain, error) {
	_, domains, err := g.load(file, code, kindSite)
	return domains, prefixed(err)
}

// IPCodes returns the codes of the geoip file named file as an ext-ip: rule
// names it, or of the IP file when file is empty, sorted and upper-case.
func (g *GeoData) IPCodes(file string) ([]string, error) {
	return g.codes(file, kindIP)
}

// SiteCodes returns the codes of the geosite file named file as an
// ext-domain: rule names it, or of the site file when file is empty, sorted
// and upper-case: the categories that geosite: rules can name.
func (g *GeoData) SiteCodes(file string) ([]string, error) {
	return g.codes(file, kindSite)
}

// SiteAttrs returns the attributes that the domains of the entry for code of
// a geosite file have, as LoadSite reads it, sorted and lowercase: those
// that geosite:code@attr rules can name, such as for a form that offers them.
func (g *GeoData) SiteAttrs(file, code string) ([]string, error) {
	domains, err := g.LoadSite(file, code)
	if err != nil {
		return nil, err
	}
	var attrs []string
	for _, d := range domains {
		for _, a := range d.Attrs {
			attrs = append(attrs, lowerASCII(a))
		}
	}
	slices.Sort(attrs)
	return slices.Compact(attrs), nil
}

// isPrivate reports whether code, case-insensitive, is PRIVATE, for which
// the built-in private and special-use ranges stand in.
func isPrivate(code string) bool {
	return strings.EqualFold(strings.TrimSpace(code), "private")
}

// privateFallback reports whether the built-in private ranges stand in for
// the entry for code that a geoip rule, or LoadIP, of kind failed to read
// with err: the PRIVATE code of a geoip file that lacks it or cannot be read.
func privateFallback(kind int, code string, err error) bool {
	return err != nil && kind == kindIP && isPrivate(code) && !errors.Is(err, ErrExtDenied) && !errors.Is(err, fs.ErrPermission) && !errors.Is(err, ErrLimit)
}

// prefixed returns err, if any, with the package name, as an error of the
// public methods rather than a cause in a RuleError.
func prefixed(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("geomatch: %w", err)
}

// defaultFile returns the default file of kind: IP or Site, or none for an
// ext: rule.
func (f GeoFiles) defaultFile(kind int) string {
	switch kind {
	case kindIP:
		return f.IP
	case kindSite:
		return f.Site
	default:
		return ""
	}
}

// fileName returns the file named file as an ext: rule of kind names it,
// or the default file of kind for "".
func (v view) fileName(file string, kind int) (string, error) {
	if file = strings.TrimSpace(file); file == "" {
		return v.cfg.defaultFile(kind), nil
	}
	return v.extPath(file, kind)
}

func (v view) key(file string, kind int) (fileKey, error) {
	name, err := v.fileName(file, kind)
	k := fileKey{name: name}
	if file != "" && v.access == ExtLocal {
		k.root = v.extDir(filepath.Dir, kind)
	}
	return k, err
}

func (g *GeoData) named(file string, kind int) (fileKey, openedFile, error) {
	v := g.view()
	k, err := v.key(file, kind)
	if err != nil {
		return k, openedFile{}, err
	}
	o := g.open(v, k)
	return k, o, o.err
}

func (g *GeoData) codes(file string, kind int) ([]string, error) {
	_, o, err := g.named(file, kind)
	if err != nil {
		return nil, prefixed(err)
	}
	_ = o.handle.Close()
	return slices.Sorted(maps.Keys(o.file.index)), nil
}

// Reset drops the indexes and compiled entries; Matchers already compiled
// keep theirs, and RefreshLives checks every Live again.
func (g *GeoData) Reset() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.resetLocked()
}

// resetLocked drops the indexes and compiled entries, and counts a
// generation. Check retains its independent metadata for active files.
func (g *GeoData) resetLocked() {
	g.gen++
	g.files, g.siteCombos, g.ipCombos, g.asn = nil, nil, nil, nil
}

// extPath resolves the file name of an ext: rule: a relative name is looked
// up in Dir, or the directory of the default file of kind, or of the other
// default file, or with FS in its root.
func (v view) extPath(file string, kind int) (string, error) {
	join, dir, abs := filepath.Join, filepath.Dir, filepath.IsAbs(file)
	if v.cfg.FS != nil {
		join, dir, abs = path.Join, path.Dir, false
	}
	if abs {
		return file, nil
	}
	if base := v.extDir(dir, kind); base != "" {
		return join(base, file), nil
	}
	return "", fmt.Errorf("%w: no directory to find %s in; set GeoFiles.Dir", ErrNoGeoData, file)
}

// extDir returns the directory of relative ext: names of kind, or "".
func (v view) extDir(dir func(string) string, kind int) string {
	first, second := v.cfg.Site, v.cfg.IP
	if kind == kindIP {
		first, second = second, first
	}
	switch {
	case v.cfg.Dir != "":
		return v.cfg.Dir
	case first != "":
		return dir(first)
	case second != "":
		return dir(second)
	case v.cfg.FS != nil:
		return "."
	default:
		return ""
	}
}

// load returns the entry for code of the file named file, as fileName reads
// it, decoded as kind.
func (g *GeoData) load(file, code string, kind int) (GeoIP, []Domain, error) {
	code = upperASCII(strings.TrimSpace(code))
	k, o, err := g.named(file, kind)
	if err != nil {
		return GeoIP{}, nil, err
	}
	f, handle, name := o.file, o.handle, k.name
	defer func() { _ = handle.Close() }()
	isIP, rec, err := f.entryKind(handle, name, code, kind)
	if err != nil {
		return GeoIP{}, nil, err
	}
	var domains []Domain
	geo, err := f.readEntry(handle, name, code, isIP, rec, func(d Domain, _ *hostRegexp) { domains = append(domains, d) })
	if err != nil {
		return GeoIP{}, nil, err
	}
	return geo, domains, nil
}

// compiledRule returns the compiled geo entry of a RuleGeoIP, RuleASN,
// RuleGeoSite or RuleExt rule, from the cache when another rule used it.
func (g *GeoData) compiledRule(v view, r Rule) (*geoIPSet, *domainSet, *source, error) {
	kind := kindAny
	switch r.Kind {
	case RuleASN:
		geo, src, err := g.compiledASN(v, r.ASN)
		return geo, nil, src, err
	case RuleGeoIP:
		kind = kindIP
	case RuleGeoSite:
		kind = kindSite
	case RuleExt:
	case RuleIP, RuleFull, RuleDomain, RuleSubdomain, RuleKeyword, RuleRegexp, RuleDotless:
		return nil, nil, nil, fmt.Errorf("%v reads no geodata", r)
	default:
		return nil, nil, nil, fmt.Errorf("unknown rule kind %d", r.Kind)
	}
	geo, site, src, err := g.compiled(v, r.File, r.Code, r.Attrs, kind)
	switch {
	case err != nil:
		return nil, nil, src, err
	case geo != nil && len(r.Attrs) > 0:
		return nil, nil, src, errors.New("attributes on a geoip entry")
	case site != nil && r.Negate:
		return nil, nil, src, errors.New("! on a geosite entry")
	}
	return geo, site, src, nil
}

// compiled returns code of the file named file, as fileName reads it,
// compiled for rules, as kind, from the cache when another rule used it: a
// geoip entry, or a geosite entry restricted to the domains having every
// attribute in attrs, which are sorted. The code PRIVATE of a geoip file
// falls back to the built-in ranges.
//
// It also returns the file it read, for Matcher.Stale: with the version it
// read, or without one if the file did not exist.
func (g *GeoData) compiled(v view, file, code string, attrs []string, kind int) (*geoIPSet, *domainSet, *source, error) {
	code = upperASCII(strings.TrimSpace(code))
	key := strings.Join(append([]string{code}, attrs...), "@")
	var geo *geoIPSet
	var site *domainSet
	var src *source
	k, err := v.key(file, kind)
	if err == nil {
		o, ok := v.batch.opened[k]
		if !ok {
			if v.batch.handles >= v.cfg.Limits.defaults().MaxFiles {
				return nil, nil, nil, fmt.Errorf("%w: too many geodata files", errGeoLimit)
			}
			o = g.open(v, k)
			if o.err == nil {
				if v.batch.versions == nil {
					v.batch.versions = make(map[string]*fileVersion)
				}
				if pinned := v.batch.versions[k.name]; pinned != nil && !sameVersion(pinned, o.info) {
					_ = o.handle.Close()
					o.handle = nil
					o.err = fmt.Errorf("%w: %s changed during compilation", ErrGeoData, k.name)
				} else {
					v.batch.versions[k.name] = o.info
				}
			}
			v.batch.opened[k] = o
			if o.handle != nil {
				v.batch.handles++
			}
		}
		err = o.err
		if err == nil {
			geo, site, err = o.compile(k.name, code, key, attrs, kind)
		}
		if k.name != "" {
			src = &source{fsys: v.cfg.FS, key: k, info: o.info}
		}
	}
	if !v.batch.requiredPrivate[file] && privateFallback(kind, code, err) {
		if src != nil {
			src.fallback = true
		}
		return builtinPrivate(), nil, src, nil
	}
	return geo, site, src, err
}

func (o openedFile) compile(name, code, key string, attrs []string, kind int) (*geoIPSet, *domainSet, error) {
	f, handle := o.file, o.handle
	isIP, rec, err := f.entryKind(handle, name, code, kind)
	if err != nil {
		return nil, nil, err
	}
	if isIP {
		if s := f.ipSets.lookup(&f.mu, code); s != nil {
			return s, nil, nil
		}
	} else if s := f.siteSets.lookup(&f.mu, key); s != nil {
		return nil, s, nil
	}
	var d domainSet
	geo, err := f.readEntry(handle, name, code, isIP, rec, func(dom Domain, re *hostRegexp) {
		for _, attr := range attrs {
			if !slices.Contains(dom.Attrs, attr) {
				return
			}
		}
		d.addDomain(dom, re)
	})
	if err != nil {
		return nil, nil, err
	}
	if isIP {
		var b ipSetBuilder
		for _, p := range geo.Prefixes {
			b.addPrefix(p)
		}
		s := &geoIPSet{set: b.build(), inverse: geo.Inverse}
		return f.ipSets.publish(&f.mu, code, s), nil, nil
	}
	d.finish()
	return nil, f.siteSets.publish(&f.mu, key, &d), nil
}

// mergedSites returns one set holding the domains of sets, built once for
// each combination, so that a Matcher with several geosite entries looks a
// host up once and Matchers with the same entries share the result.
func (g *GeoData) mergedSites(sets []*domainSet) *domainSet {
	return merged(g, &g.siteCombos, sets, mergeDomainSets)
}

// mergedIPs is mergedSites for geoip entries.
func (g *GeoData) mergedIPs(sets []*ipSet) *ipSet {
	return merged(g, &g.ipCombos, sets, mergeIPSets)
}

// merged returns merge(sets) from cache, building it once for each
// combination of sets regardless of their order. The cache holds it weakly:
// it goes when no Matcher uses it any more, so combinations that policies
// stop using do not accumulate. The sets do not change once built, so they
// are merged without holding the lock.
func merged[T any](g *GeoData, cache *weakCache[T], sets []*T, merge func([]*T) *T) *T {
	key := comboKey(sets)
	s := cache.lookup(&g.mu, key)
	if s != nil {
		return s
	}
	return cache.publish(&g.mu, key, merge(sets))
}

// weakCache maps keys to values that it holds only while something else
// does, such as a Matcher, so that entries no longer used go away. Its
// methods are called with the lock of its GeoData held, which removing an
// entry takes.
type weakCache[T any] map[string]weak.Pointer[T]

func (c *weakCache[T]) lookup(mu *sync.Mutex, key string) *T {
	mu.Lock()
	defer mu.Unlock()
	return c.get(key)
}
func (c *weakCache[T]) publish(mu *sync.Mutex, key string, v *T) *T {
	mu.Lock()
	defer mu.Unlock()
	if prev := c.get(key); prev != nil {
		return prev
	}
	c.put(mu, key, v)
	return v
}

// get returns the value of key, or nil.
func (c *weakCache[T]) get(key string) *T {
	return (*c)[key].Value()
}

// put sets the value of key and removes the entry, holding mu, once v is
// no longer used.
func (c *weakCache[T]) put(mu *sync.Mutex, key string, v *T) {
	if *c == nil {
		*c = make(weakCache[T])
	}
	wp := weak.Make(v)
	(*c)[key] = wp
	runtime.AddCleanup(v, func(key string) {
		mu.Lock()
		defer mu.Unlock()
		if (*c)[key] == wp {
			delete(*c, key)
		}
	}, key)
}

// comboKey identifies a combination of compiled entries regardless of order.
func comboKey[T any](sets []*T) string {
	parts := make([]string, len(sets))
	for i, s := range sets {
		parts[i] = fmt.Sprintf("%p", s)
	}
	slices.Sort(parts)
	return strings.Join(parts, ",")
}

type openedFile struct {
	file   *datFile
	handle geoFile
	info   *fileVersion
	err    error
}

func (g *GeoData) open(v view, k fileKey) openedFile {
	if k.name == "" {
		return openedFile{err: ErrNoGeoData}
	}
	file, err := k.open(v.cfg.FS)
	if err != nil {
		g.mu.Lock()
		if v.cfgGen == g.cfgGen && len(g.missing) < maxMissing {
			if g.missing == nil {
				g.missing = make(map[fileKey]bool)
			}
			g.missing[k] = true
		}
		g.mu.Unlock()
		return openedFile{err: err}
	}
	fi, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return openedFile{err: err}
	}
	g.mu.Lock()
	prev := g.files[k]
	if v.cfgGen != g.cfgGen {
		prev = nil
	}
	g.mu.Unlock()
	version := versionOf(fi)
	o := indexFile(file, version, prev, v.cfg.Limits.defaults())
	if o.err != nil {
		return o
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if v.cfgGen != g.cfgGen {
		return o
	}
	if latest := g.files[k]; latest != prev && latest != nil {
		if sameVersion(latest.info, version) {
			o.file = latest
		}
		return o
	}
	if g.files == nil {
		g.files = make(map[fileKey]*datFile)
	}
	if g.tracked == nil {
		g.tracked = make(map[fileKey]*fileVersion)
	}
	if g.tracked[k] == nil && len(g.tracked) >= v.cfg.Limits.defaults().MaxFiles {
		for victim := range g.tracked {
			delete(g.tracked, victim)
			delete(g.files, victim)
			break
		}
		g.gen++
	}
	if old := g.tracked[k]; g.missing[k] || old != nil && !sameVersion(version, old) {
		g.gen++
	}
	delete(g.missing, k)
	g.tracked[k] = version
	g.files[k] = o.file
	return o
}

func indexFile(file fs.File, fi *fileVersion, prev *datFile, l GeoLimits) openedFile {
	size := fi.size
	fail := func(err error) openedFile { _ = file.Close(); return openedFile{info: fi, err: err} }
	if size < 0 || size > l.MaxFileBytes {
		return fail(fmt.Errorf("%w: file size %d", errGeoLimit, size))
	}
	handle, readAt := file.(geoFile)
	if prev != nil && sameVersion(prev.info, fi) {
		if readAt {
			return openedFile{file: prev, handle: handle, info: fi}
		}
		if prev.data != nil {
			_ = file.Close()
			return openedFile{file: prev, handle: nopCloser{bytes.NewReader(prev.data)}, info: fi}
		}
	}
	var data []byte
	if !readAt {
		var err error
		budget := min(l.MaxFileBytes, int64(math.MaxInt)-1)
		data, err = io.ReadAll(io.LimitReader(file, budget+1))
		if err != nil {
			return fail(err)
		}
		if int64(len(data)) > budget {
			return fail(errGeoLimit)
		}
		_ = file.Close()
		size, handle = int64(len(data)), nopCloser{bytes.NewReader(data)}
	}
	index, err := indexDat(handle, size, l)
	if err != nil {
		_ = handle.Close()
		return openedFile{info: fi, err: err}
	}
	return openedFile{file: &datFile{info: fi, index: index, data: data}, handle: handle, info: fi}
}

// fsPath returns name as a path of GeoFiles.FS.
func fsPath(name string) string {
	return path.Clean(filepath.ToSlash(name))
}

var privatePrefixes = func() []netip.Prefix {
	texts := []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
		"::/127", "fc00::/7", "fe80::/10", "ff00::/8",
	}
	out := make([]netip.Prefix, 0, len(texts))
	for _, s := range texts {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// builtinPrivate is the compiled form of privatePrefixes.
var builtinPrivate = sync.OnceValue(func() *geoIPSet {
	var b ipSetBuilder
	for _, p := range privatePrefixes {
		b.addPrefix(p)
	}
	return &geoIPSet{set: b.build()}
})

// Source is a geodata file that a Matcher was compiled from.
type Source struct {
	ModTime time.Time
	File    string
	Size    int64
	// Missing reports that compilation could obtain no file metadata,
	// for example because the file was absent or access was denied.
	Missing bool
}

// source is a file read for a Matcher, with the version read, or nil info
// when the file could not be opened or statted.
type source struct {
	fsys fs.FS
	info *fileVersion
	key  fileKey
	// fallback marks a file whose entry could not be read, for which the
	// built-in private ranges stand in.
	fallback bool
}

// export returns s as a Source.
func (s source) export() Source {
	if s.info == nil {
		return Source{File: s.key.name, Missing: true}
	}
	return Source{File: s.key.name, Size: s.info.size, ModTime: s.info.mod}
}

// changed reports whether the file named by s is no longer the version
// read, or exists after it did not.
func (s source) changed() bool {
	return fileChanged(s.fsys, s.key, s.info)
}

// fileChanged reports whether the file name of fsys, or of the operating
// system if fsys is nil, is no longer the version info, or exists when info
// is nil, as it did not.
func fileChanged(fsys fs.FS, k fileKey, info *fileVersion) bool {
	f, err := k.open(fsys)
	if err != nil {
		return info != nil
	}
	defer func() { _ = f.Close() }()
	if info == nil {
		return true
	}
	fi, err := f.Stat()
	return err != nil || !sameVersion(info, versionOf(fi))
}
