package geomatch

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"regexp/syntax"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Live holds rules and the Matcher compiled from them, and compiles them
// again when their geodata files change or the rules do, so that a running
// program picks up new geodata. Queries take the current Matcher without
// locking; a new one replaces it whole, so no query sees a mix of old and
// new data. Live starts no goroutines: call Refresh when the files may have
// changed, or run Watch; a program with many Lives on one GeoData refreshes
// them all with GeoData.RefreshLives or GeoData.WatchLives.
//
// Replace a geodata file by renaming a new file over it rather than by
// writing it in place, so that compilation never reads a partially written
// file and the change is seen even if size and time stay the same.
//
// The methods are safe for concurrent use.
type Live struct {
	cur      atomic.Pointer[Matcher]
	rejected map[int]error
	err      error     // of the current Matcher's compile
	tried    *snapshot // the geodata of a compile that Refresh rejected, for refresh
	failed   error     // of the last Refresh, which kept the Matcher, or nil
	tag      any       // of SetTag
	// rules are compiled with Compile, or parsed, when byRule is set, with
	// CompileRules.
	rules    []string
	parsed   []Rule
	compiler Compiler
	// seen is the generation of the compiler's GeoData when the Live last
	// compiled or checked its files, so that GeoData.RefreshLives skips it
	// while no file changed.
	seen     atomic.Uint64
	inputLen int
	mu       sync.Mutex // serializes compiles
	byRule   bool
}

// due reports whether the files of l may have changed since it last
// compiled or checked them, now that the GeoData is at generation gen.
func (l *Live) due(gen uint64) bool {
	return l.seen.Load() != gen
}

// NewLive compiles rules with c, as c.Compile does: the error lists the
// rules skipped, and the Live holds the others.
func NewLive(c Compiler, rules []string) (*Live, error) {
	l := &Live{compiler: c}
	l.setText(rules)
	return newLive(l)
}

// NewLiveRules is NewLive for parsed or built rules, which it compiles as
// c.CompileRules does.
func NewLiveRules(c Compiler, rules []Rule) (*Live, error) {
	l := &Live{compiler: c}
	l.setParsed(rules)
	return newLive(l)
}

func newLive(l *Live) (*Live, error) {
	gen := l.generation()
	m, err := l.compile(nil)
	l.cur.Store(m)
	l.err = cloneReport(err)
	l.seen.Store(l.seenAfter(gen))
	if g := l.compiler.GeoData; g != nil {
		g.addLive(l)
	}
	return l, err
}

// compile compiles the rules of l.
func (l *Live) compile(requiredPrivate map[string]bool) (*Matcher, error) {
	return l.compiler.compile(l.inputLen, func(rd *ruleReader, i int) (string, Rule, error) {
		if err := l.rejected[i]; err != nil {
			return "", Rule{}, err
		}
		if l.byRule {
			return rd.structured(l.parsed[i])
		}
		r, err := rd.read(l.rules[i])
		return l.rules[i], r, err
	}, l.byRule, requiredPrivate)
}

// generation returns the generation of the compiler's GeoData.
func (l *Live) generation() uint64 {
	return l.compiler.GeoData.Generation()
}

// unseen is a seen that no generation equals.
const unseen = ^uint64(0)

// seenAfter returns what seen records after a compile or check that started
// at generation gen: gen, or unseen while a rule failed on geodata or a file
// was missing, since GeoData.Check may not watch such files, so that
// RefreshLives refreshes the Live every time, as Refresh would see the fix.
func (l *Live) seenAfter(gen uint64) uint64 {
	if l.tried != nil || errors.Is(l.err, ErrGeoData) || l.Matcher().untracked() {
		return unseen
	}
	return gen
}

// Retain only the bounded input prefix. Oversized entries keep their error
// and original position so that a refresh reports them again.
func (l *Live) setText(rules []string) {
	l.parsed, l.rejected, l.byRule, l.inputLen = nil, nil, false, len(rules)
	n, _ := l.compiler.inputCount(len(rules))
	l.rules = slices.Clone(rules[:n])
	for i, s := range l.rules {
		s = trimRule(s)
		if len(s) > l.compiler.Limits.ruleLen() {
			if !isComment(s) {
				l.reject(i, errRuleLimit)
			}
			s = ""
		}
		l.rules[i] = strings.Clone(s)
	}
}
func (l *Live) setParsed(rules []Rule) {
	l.rules, l.rejected, l.byRule, l.inputLen = nil, nil, true, len(rules)
	n, _ := l.compiler.inputCount(len(rules))
	l.parsed = make([]Rule, n)
	rd := l.compiler.reader(view{})
	for i, r := range rules[:n] {
		if _, err := rd.spelling(r); err != nil {
			l.reject(i, err)
			continue
		}
		l.parsed[i] = r.clone()
	}
}
func (l *Live) reject(i int, err error) {
	if l.rejected == nil {
		l.rejected = make(map[int]error)
	}
	l.rejected[i] = err
}

// Matcher returns the current Matcher, for queries, such as
// live.Matcher().Match(addr). Take it once for queries that belong together.
// A Policy or Router given the Live follows it by itself:
//
//	p := geomatch.Policy{Allow: live}
func (l *Live) Matcher() *Matcher {
	if l == nil {
		return nil
	}
	if m := l.cur.Load(); m != nil {
		return m
	}
	return matchNothing
}

// Err returns the compilation error stored with the current Matcher, or nil.
// The error lists the rules that were skipped.
func (l *Live) Err() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return cloneReport(l.err)
}

// Rules returns the rules that the Live compiles; rules given as Rule values
// in the spelling of Rule.String. Text is trimmed. The slice ends at MaxLines,
// and entries exceeding the size budget have empty spellings.
func (l *Live) Rules() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.byRule {
		out := make([]string, len(l.parsed))
		for i, r := range l.parsed {
			out[i] = r.String()
		}
		return out
	}
	return slices.Clone(l.rules)
}

// Update replaces the rules and compiles them, replacing the Matcher even if
// rules are skipped, which the error lists as Compile's does.
//
// Update compiles every rule, also to change one: the Matcher merges all
// address rules into one sorted set and all domain rules into one table, so
// a change rebuilds them whole either way, and geoip: and geosite: entries
// are compiled once and shared through the GeoData. Parsing the rule text
// again is a small share of compilation, which takes time and memory linear
// in the number of rules, and a cache of parsed rules would hold a second
// copy of every rule to save it.
func (l *Live) Update(rules []string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.setText(rules)
	return l.recompileLocked()
}

// UpdateRules is Update for parsed or built rules, which it compiles as
// Compiler.CompileRules does.
func (l *Live) UpdateRules(rules []Rule) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.setParsed(rules)
	return l.recompileLocked()
}

func (l *Live) recompileLocked() error {
	gen := l.generation()
	m, err := l.compile(nil)
	l.err, l.tried, l.failed = cloneReport(err), nil, nil
	l.cur.Store(m)
	l.seen.Store(l.seenAfter(gen))
	return err
}

// Refresh compiles the rules again if a geodata file that the current
// Matcher was compiled from has changed, and reports whether it replaced
// the Matcher. It checks the files' metadata only, so it is cheap to call
// often.
//
// A rule that compiled before but whose new geodata cannot be read, such as
// a file removed or replaced by a broken one, keeps the current Matcher:
// Refresh returns false and the compilation error, and compiles again once
// the files change. If Refresh installs a new Matcher, its error reports
// the skipped rules, as Err does, or is nil if no rules were skipped.
func (l *Live) Refresh() (bool, error) { return l.refresh(false) }

// refresh is Refresh, which with checked compares the files with the
// versions that GeoData.Check just recorded, as snapshot.stale does.
func (l *Live) refresh(checked bool) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	// The generation before the check: a change after it grows it again.
	gen := l.generation()
	defer func() { l.seen.Store(l.seenAfter(gen)) }()
	check := &l.Matcher().snapshot
	if l.tried != nil {
		check = l.tried
	}
	if !check.stale(checked) {
		return false, nil
	}
	var requiredPrivate map[string]bool
	for _, p := range l.Matcher().probes {
		if p.geo != nil && isPrivate(p.rule.Code) && p.geo != builtinPrivate() {
			if requiredPrivate == nil {
				requiredPrivate = make(map[string]bool)
			}
			requiredPrivate[p.rule.File] = true
		}
	}
	m, err := l.compile(requiredPrivate)
	if newGeoFailure(err, l.err) {
		tried := m.snapshot // not the Matcher, which holds the rules
		l.tried, l.failed = &tried, cloneReport(err)
		return false, err
	}
	l.err, l.tried, l.failed = cloneReport(err), nil, nil
	l.cur.Store(m)
	return true, err
}

// RefreshErr returns the error of the last Refresh, or GeoData.RefreshLives,
// that kept the current Matcher because new geodata broke a rule that
// compiled before, such as a file replaced by a broken one; or nil once the
// Matcher follows the files again. Err, of the current Matcher, does not
// report it, so health checks should look at both.
func (l *Live) RefreshErr() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return cloneReport(l.failed)
}

// SetTag attaches v to the Live, such as the user or the list it holds the
// rules of, for reports of GeoData.RefreshLives; a map from Lives to such
// values would keep the Lives that the program dropped.
func (l *Live) SetTag(v any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.tag = v
}

// Tag returns the value of SetTag, or nil.
func (l *Live) Tag() any {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.tag
}

// cloneReport separates mutable error entries from the report held by Live.
func cloneReport(err error) error {
	var errs RuleErrors
	if !errors.As(err, &errs) {
		return err
	}
	out := make(RuleErrors, len(errs))
	for i, e := range errs {
		c := *e
		c.Err = cloneCause(e.Err)
		out[i] = &c
	}
	return out
}

// Clone diagnostics crossing the Live boundary. Unknown filesystem errors
// retain their message and documented classifications.
func cloneCause(err error) error {
	d := &diagnosticError{msg: err.Error()}
	if e, ok := errors.AsType[*fs.PathError](err); ok {
		c := *e
		c.Err = cloneCause(e.Err)
		d.causes = append(d.causes, &c)
	} else if e, ok := errors.AsType[*KindError](err); ok {
		c := *e
		d.causes = append(d.causes, &c)
	} else if e, ok := errors.AsType[*SyntaxError](err); ok {
		c := *e
		d.causes = append(d.causes, &c)
	} else if e, ok := errors.AsType[*syntax.Error](err); ok {
		c := *e
		d.causes = append(d.causes, &c)
	} else if e, ok := errors.AsType[systemError](err); ok {
		d.causes = append(d.causes, e)
	}
	for _, target := range []error{ErrLimit, ErrNoGeoData, ErrCodeNotFound, ErrKindDisabled, ErrPortsDisabled, ErrExtDenied, ErrInvalidRule, ErrGeoData, fs.ErrNotExist, fs.ErrPermission, fs.ErrInvalid, fs.ErrExist, fs.ErrClosed, io.EOF, io.ErrUnexpectedEOF} {
		if errors.Is(err, target) {
			d.causes = append(d.causes, target)
		}
	}
	return d
}

type diagnosticError struct {
	msg    string
	causes []error
}

func (e *diagnosticError) Error() string   { return e.msg }
func (e *diagnosticError) Unwrap() []error { return e.causes }

// Refresh compares the skipped input positions in two ordered reports.
// A previously skipped rule can change error class without losing a rule.
func newGeoFailure(err, previous error) bool {
	old, _ := errors.AsType[RuleErrors](previous)
	current, _ := errors.AsType[RuleErrors](err)
	for _, e := range current {
		for len(old) > 0 && old[0].Index < e.Index {
			old = old[1:]
		}
		if (len(old) == 0 || old[0].Index != e.Index) && errors.Is(e, errFileDependency) {
			return true
		}
	}
	return false
}

// Watch calls Refresh every interval until ctx is done, and report, if not
// nil, with the result of each Refresh that replaced the Matcher or failed.
// It returns ctx.Err(), or an error at once if interval is not positive.
// Run it in its own goroutine:
//
//	go live.Watch(ctx, time.Minute, func(replaced bool, err error) {
//		if err != nil {
//			log.Printf("geodata: replaced=%v: %v", replaced, err)
//		}
//	})
func (l *Live) Watch(ctx context.Context, interval time.Duration, report func(replaced bool, err error)) error {
	return every(ctx, interval, "Watch", func() {
		replaced, err := l.Refresh()
		if report != nil && (replaced || err != nil) {
			report(replaced, err)
		}
	})
}

// every calls f every interval until ctx is done and returns ctx.Err(), or
// an error at once, naming the method, if interval is not positive.
func every(ctx context.Context, interval time.Duration, method string, f func()) error {
	if interval <= 0 {
		return errors.New("geomatch: " + method + " interval must be positive")
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			f()
		}
	}
}
