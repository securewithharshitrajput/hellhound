// Package tech identifies the technologies behind a web application —
// CMS, framework, language, web server, CDN, cloud storage — from the
// answers a scan already receives: response headers, cookies, meta tags,
// the HTML, the scripts it loads and the URL.
//
// Rules use the Wappalyzer technology format, so a hellhound pack and a
// Wappalyzer-format file can be loaded side by side:
//
//	"Nginx": {
//	  "cats": [3],
//	  "headers": {"Server": "nginx(?:/([\\d.]+))?\\;version:\\1"},
//	  "implies": "...", "excludes": "...", "requires": "..."
//	}
//
// A pattern is a regular expression (matched case-insensitively), with
// optional tags after "\;": "version:\1" builds the version from capture
// groups ("\1?yes:no" picks by whether group 1 matched), "confidence:50"
// makes the match count half. Expressions Go cannot compile (look-arounds,
// back-references) are skipped and counted, never fatal.
//
// The default pack (pack.json, written for hellhound and MIT-licensed like
// the rest of the code) adds two hellhound-only keys per technology,
// ignored by other tools: "words" (paths worth fuzzing on that stack) and
// "checks" (read-only requests that confirm a stack-specific exposure).
package tech

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

//go:embed pack.json
var defaultPack []byte

// maxRulesFile bounds one rules file.
const maxRulesFile = 64 << 20

// maxHTML bounds how much of a page the html patterns scan.
const maxHTML = 1 << 20

// Pattern is one compiled rule pattern.
type pattern struct {
	re         *regexp.Regexp
	version    string // template: "\1", "\1?a:b"
	confidence int
	id         int // unique across the rule set (a pattern counts once)
}

// Check is a read-only request that confirms a stack-specific exposure.
type Check struct {
	Path     string `json:"path"`
	Match    string `json:"match"`            // regular expression the answer must contain
	Status   []int  `json:"status,omitempty"` // accepted statuses (default 200)
	Severity string `json:"severity"`         // high, medium, low, info
	Title    string `json:"title"`
	re       *regexp.Regexp
}

// Tech is one technology's rules.
type Tech struct {
	Name       string
	Categories []string
	Website    string
	headers    map[string][]pattern // lower-cased header name
	cookies    map[string][]pattern
	meta       map[string][]pattern // lower-cased meta name/property
	html       []pattern
	scriptSrc  []pattern
	url        []pattern
	implies    []implied
	excludes   []string
	requires   []string
	Words      []string
	Checks     []Check
}

type implied struct {
	name       string
	confidence int
}

// Rules is a loaded rule set.
type Rules struct {
	techs   map[string]*Tech
	order   []string
	nextID  int
	Skipped int // patterns Go's regexp cannot compile
}

// Default returns the embedded pack.
func Default() *Rules {
	r := &Rules{techs: map[string]*Tech{}}
	if err := r.Add(defaultPack, "built-in pack"); err != nil {
		panic("tech: the built-in pack does not load: " + err.Error())
	}
	return r
}

// Load adds rules from a file or from every *.json file in a directory
// (Wappalyzer keeps one file per letter, with categories.json beside them).
// A technology already known keeps its words and checks unless the new
// rules bring their own.
func (r *Rules) Load(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	files := []string{path}
	var cats map[string]string
	if st.IsDir() {
		files, _ = filepath.Glob(filepath.Join(path, "*.json"))
		sort.Strings(files)
		for i := 0; i < len(files); i++ {
			if filepath.Base(files[i]) == "categories.json" {
				b, err := readBounded(files[i])
				if err != nil {
					return err
				}
				if cats, err = parseCategories(b); err != nil {
					return fmt.Errorf("%s: %w", files[i], err)
				}
				files = append(files[:i], files[i+1:]...)
				i--
			}
		}
		if len(files) == 0 {
			return fmt.Errorf("%s: no .json rule files", path)
		}
	}
	for _, f := range files {
		b, err := readBounded(f)
		if err != nil {
			return err
		}
		if err := r.add(b, f, cats); err != nil {
			return err
		}
	}
	return nil
}

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxRulesFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxRulesFile {
		return nil, fmt.Errorf("%s is larger than %d MB", path, maxRulesFile>>20)
	}
	return b, nil
}

// Add adds rules from one JSON document: {"technologies": {...},
// "categories": {...}} or a bare {"Name": {...}} map.
func (r *Rules) Add(doc []byte, source string) error { return r.add(doc, source, nil) }

func (r *Rules) add(doc []byte, source string, cats map[string]string) error {
	if r.techs == nil {
		r.techs = map[string]*Tech{} // a zero Rules is an empty, usable set
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(doc, &top); err != nil {
		return fmt.Errorf("%s: %w", source, err)
	}
	techsRaw := top
	if t, ok := top["technologies"]; ok {
		techsRaw = nil // a fresh map: decoding into top would merge into it
		if err := json.Unmarshal(t, &techsRaw); err != nil {
			return fmt.Errorf("%s: technologies: %w", source, err)
		}
		if c, ok := top["categories"]; ok {
			parsed, err := parseCategories(c)
			if err != nil {
				return fmt.Errorf("%s: %w", source, err)
			}
			cats = parsed
		}
	}
	names := make([]string, 0, len(techsRaw))
	for n := range techsRaw {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		var raw rawTech
		if err := json.Unmarshal(techsRaw[name], &raw); err != nil {
			return fmt.Errorf("%s: %s: %w", source, name, err)
		}
		t, err := r.compile(name, raw, cats)
		if err != nil {
			return fmt.Errorf("%s: %s: %w", source, name, err)
		}
		if old := r.techs[name]; old != nil {
			if len(t.Words) == 0 {
				t.Words = old.Words
			}
			if len(t.Checks) == 0 {
				t.Checks = old.Checks
			}
		} else {
			r.order = append(r.order, name)
		}
		r.techs[name] = t
	}
	return nil
}

func parseCategories(b []byte) (map[string]string, error) {
	var raw map[string]struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("categories: %w", err)
	}
	out := map[string]string{}
	for id, c := range raw {
		out[id] = c.Name
	}
	return out, nil
}

// strList is a JSON string or array of strings.
type strList []string

func (s *strList) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*s = strList{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return fmt.Errorf("expected a string or a list of strings")
	}
	*s = many
	return nil
}

// strMap is a JSON object of string-or-list values.
type strMap map[string]strList

type rawTech struct {
	Cats      []json.Number `json:"cats"`
	Website   string        `json:"website"`
	Headers   strMap        `json:"headers"`
	Cookies   strMap        `json:"cookies"`
	Meta      strMap        `json:"meta"`
	HTML      strList       `json:"html"`
	ScriptSrc strList       `json:"scriptSrc"`
	Scripts   strList       `json:"scripts"` // older name of scriptSrc in some files
	URL       strList       `json:"url"`
	Implies   strList       `json:"implies"`
	Excludes  strList       `json:"excludes"`
	Requires  strList       `json:"requires"`
	Words     []string      `json:"words"`
	Checks    []Check       `json:"checks"`
}

func (r *Rules) compile(name string, raw rawTech, cats map[string]string) (*Tech, error) {
	t := &Tech{Name: name, Website: raw.Website, Words: raw.Words}
	for _, c := range raw.Cats {
		if n := cats[c.String()]; n != "" {
			t.Categories = append(t.Categories, n)
		}
	}
	pats := func(list strList) []pattern {
		var out []pattern
		for _, s := range list {
			if p, ok := r.parsePattern(s); ok {
				out = append(out, p)
			}
		}
		return out
	}
	pmap := func(m strMap) map[string][]pattern {
		out := map[string][]pattern{}
		for k, v := range m {
			if ps := pats(v); len(ps) > 0 {
				out[strings.ToLower(k)] = ps
			}
		}
		return out
	}
	t.headers, t.meta = pmap(raw.Headers), pmap(raw.Meta)
	t.cookies = map[string][]pattern{}
	for k, v := range raw.Cookies { // cookie names are case-sensitive
		if ps := pats(v); len(ps) > 0 {
			t.cookies[k] = ps
		}
	}
	t.html, t.url = pats(raw.HTML), pats(raw.URL)
	t.scriptSrc = append(pats(raw.ScriptSrc), pats(raw.Scripts)...)
	for _, s := range raw.Implies {
		n, tags := splitTags(s)
		c := 100
		if v, err := strconv.Atoi(tags["confidence"]); err == nil {
			c = v
		}
		t.implies = append(t.implies, implied{strings.TrimSpace(n), c})
	}
	for _, s := range raw.Excludes {
		t.excludes = append(t.excludes, strings.TrimSpace(s))
	}
	for _, s := range raw.Requires {
		t.requires = append(t.requires, strings.TrimSpace(s))
	}
	for i := range raw.Checks {
		c := &raw.Checks[i]
		if !strings.HasPrefix(c.Path, "/") {
			return nil, fmt.Errorf("check path %q must start with /", c.Path)
		}
		re, err := regexp.Compile(c.Match)
		if err != nil {
			return nil, fmt.Errorf("check %s: %w", c.Path, err)
		}
		c.re = re
		switch c.Severity {
		case "high", "medium", "low", "info":
		default:
			return nil, fmt.Errorf("check %s: severity must be high, medium, low or info", c.Path)
		}
	}
	t.Checks = raw.Checks
	return t, nil
}

// splitTags splits "regex\;version:\1\;confidence:50".
func splitTags(s string) (string, map[string]string) {
	parts := strings.Split(s, `\;`)
	tags := map[string]string{}
	for _, p := range parts[1:] {
		if k, v, ok := strings.Cut(p, ":"); ok {
			tags[strings.TrimSpace(k)] = v
		}
	}
	return parts[0], tags
}

func (r *Rules) parsePattern(s string) (pattern, bool) {
	expr, tags := splitTags(s)
	re, err := regexp.Compile("(?i)" + expr)
	if err != nil {
		r.Skipped++
		return pattern{}, false
	}
	p := pattern{re: re, version: tags["version"], confidence: 100}
	if v, err := strconv.Atoi(tags["confidence"]); err == nil && v >= 0 && v <= 100 {
		p.confidence = v
	}
	r.nextID++
	p.id = r.nextID
	return p, true
}

// version fills a version template from a match's groups.
func version(tmpl string, groups []string) string {
	if tmpl == "" {
		return ""
	}
	group := func(n int) string {
		if n < len(groups) {
			return groups[n]
		}
		return ""
	}
	// "\1?a:b": a when group 1 matched, else b.
	if m := ternaryRe.FindStringSubmatch(tmpl); m != nil {
		n, _ := strconv.Atoi(m[1])
		if group(n) != "" {
			tmpl = m[2]
		} else {
			tmpl = m[3]
		}
	}
	out := groupRe.ReplaceAllStringFunc(tmpl, func(g string) string {
		n, _ := strconv.Atoi(g[1:])
		return group(n)
	})
	out = strings.TrimSpace(out)
	if len(out) > 40 {
		out = out[:40]
	}
	return out
}

var (
	ternaryRe = regexp.MustCompile(`^\\(\d+)\?([^:]*):(.*)$`)
	groupRe   = regexp.MustCompile(`\\\d+`)
)

// Names lists the technologies the rules know.
func (r *Rules) Names() []string { return append([]string(nil), r.order...) }

// Get returns a technology's rules, or nil.
func (r *Rules) Get(name string) *Tech { return r.techs[name] }

// Page is one answer to analyze.
type Page struct {
	URL    string
	Header http.Header
	Body   []byte
}

// Detection is a technology found, with how sure the match is (0–100) and
// what showed it.
type Detection struct {
	Name       string   `json:"name"`
	Version    string   `json:"version,omitempty"`
	Confidence int      `json:"confidence"`
	Categories []string `json:"categories,omitempty"`
	Evidence   []string `json:"evidence,omitempty"`
	Website    string   `json:"website,omitempty"`
}

// String is "Name Version".
func (d Detection) String() string {
	if d.Version != "" {
		return d.Name + " " + d.Version
	}
	return d.Name
}

var (
	metaTagRe   = regexp.MustCompile(`(?is)<meta\s[^>]*>`)
	metaNameRe  = regexp.MustCompile(`(?is)\b(?:name|property|http-equiv)\s*=\s*["']?([^"'\s>]+)`)
	metaValueRe = regexp.MustCompile(`(?is)\bcontent\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	scriptSrcRe = regexp.MustCompile(`(?is)<script\s[^>]*\bsrc\s*=\s*["']?([^"'\s>]+)`)
)

type hit struct {
	confidence map[int]int // pattern id -> confidence
	version    string
	evidence   []string
}

// Analyze finds the technologies the pages show. Pages are typically the
// start page and one not-found answer (error pages name their server and
// framework more often than anything else).
func (r *Rules) Analyze(pages ...Page) []Detection {
	hits := map[string]*hit{}
	record := func(t *Tech, p pattern, groups []string, ev string) {
		h := hits[t.Name]
		if h == nil {
			h = &hit{confidence: map[int]int{}}
			hits[t.Name] = h
		}
		h.confidence[p.id] = p.confidence
		if v := version(p.version, groups); len(v) > len(h.version) {
			h.version = v
		}
		if len(h.evidence) < 6 && !contains(h.evidence, ev) {
			h.evidence = append(h.evidence, ev)
		}
	}
	for _, pg := range pages {
		body := pg.Body
		if len(body) > maxHTML {
			body = body[:maxHTML]
		}
		html := string(body)
		meta := map[string][]string{}
		for _, tag := range metaTagRe.FindAllString(html, 200) {
			n, v := metaNameRe.FindStringSubmatch(tag), metaValueRe.FindStringSubmatch(tag)
			if n != nil && v != nil {
				k := strings.ToLower(n[1])
				meta[k] = append(meta[k], v[1]+v[2]+v[3])
			}
		}
		var scripts []string
		for _, m := range scriptSrcRe.FindAllStringSubmatch(html, 500) {
			scripts = append(scripts, m[1])
		}
		cookies := map[string]string{}
		for _, sc := range pg.Header.Values("Set-Cookie") {
			pair, _, _ := strings.Cut(sc, ";")
			if n, v, ok := strings.Cut(pair, "="); ok && strings.TrimSpace(n) != "" {
				cookies[strings.TrimSpace(n)] = strings.TrimSpace(v)
			}
		}
		for _, name := range r.order {
			t := r.techs[name]
			for hname, ps := range t.headers {
				for _, v := range pg.Header.Values(hname) {
					for _, p := range ps {
						if g := p.re.FindStringSubmatch(v); g != nil {
							record(t, p, g, "header "+http.CanonicalHeaderKey(hname)+": "+short(v))
						}
					}
				}
			}
			for cname, ps := range t.cookies {
				v, ok := cookies[cname]
				if !ok {
					continue
				}
				for _, p := range ps {
					if g := p.re.FindStringSubmatch(v); g != nil {
						record(t, p, g, "cookie "+cname) // never the value: it may be a session
					}
				}
			}
			for mname, ps := range t.meta {
				for _, v := range meta[mname] {
					for _, p := range ps {
						if g := p.re.FindStringSubmatch(v); g != nil {
							record(t, p, g, "meta "+mname+": "+short(v))
						}
					}
				}
			}
			for _, p := range t.html {
				if g := p.re.FindStringSubmatch(html); g != nil {
					record(t, p, g, "html: "+short(g[0]))
				}
			}
			for _, s := range scripts {
				for _, p := range t.scriptSrc {
					if g := p.re.FindStringSubmatch(s); g != nil {
						record(t, p, g, "script "+short(s))
					}
				}
			}
			if pg.URL != "" {
				for _, p := range t.url {
					if g := p.re.FindStringSubmatch(pg.URL); g != nil {
						record(t, p, g, "url "+short(pg.URL))
					}
				}
			}
		}
	}

	conf := map[string]int{}
	for name, h := range hits {
		sum := 0
		for _, c := range h.confidence {
			sum += c
		}
		conf[name] = min(sum, 100)
	}
	// A technology that needs another is only kept with it.
	for changed := true; changed; {
		changed = false
		for name := range conf {
			if t := r.techs[name]; t != nil {
				for _, req := range t.requires {
					if _, ok := conf[req]; !ok {
						delete(conf, name)
						changed = true
						break
					}
				}
			}
		}
	}
	// Implied technologies, transitively, at the implying one's confidence.
	impliedBy := map[string]string{}
	for i := 0; i < len(r.order); i++ {
		grew := false
		for name, c := range conf {
			t := r.techs[name]
			if t == nil {
				continue
			}
			for _, im := range t.implies {
				ic := c * im.confidence / 100
				if ic > conf[im.name] {
					if _, known := conf[im.name]; !known {
						impliedBy[im.name] = name
					}
					conf[im.name] = ic
					grew = true
				}
			}
		}
		if !grew {
			break
		}
	}
	for name := range conf {
		if t := r.techs[name]; t != nil {
			for _, ex := range t.excludes {
				delete(conf, ex)
			}
		}
	}
	var out []Detection
	for name, c := range conf {
		if c <= 0 {
			continue
		}
		d := Detection{Name: name, Confidence: c}
		if t := r.techs[name]; t != nil {
			d.Categories, d.Website = t.Categories, t.Website
		}
		if h := hits[name]; h != nil {
			d.Version, d.Evidence = h.version, h.evidence
		} else if by := impliedBy[name]; by != "" {
			d.Evidence = []string{"implied by " + by}
		}
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Confidence != out[j].Confidence {
			return out[i].Confidence > out[j].Confidence
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// short trims evidence to one readable line.
func short(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 80 {
		s = s[:77] + "..."
	}
	return s
}

// Words returns the fuzz words for the detected technologies (confidence
// at least minConfidence), deduplicated, in rule order.
func (r *Rules) Words(ds []Detection, minConfidence int) []string {
	seen := map[string]bool{}
	var out []string
	for _, d := range ds {
		t := r.techs[d.Name]
		if t == nil || d.Confidence < minConfidence {
			continue
		}
		for _, w := range t.Words {
			if !seen[w] {
				seen[w] = true
				out = append(out, w)
			}
		}
	}
	return out
}

// PlannedCheck is a check to run for a detected technology.
type PlannedCheck struct {
	Tech string
	Check
}

// Checks returns the checks for the detected technologies, deduplicated
// by path (the first technology claiming a path wins).
func (r *Rules) Checks(ds []Detection, minConfidence int) []PlannedCheck {
	seen := map[string]bool{}
	var out []PlannedCheck
	for _, d := range ds {
		t := r.techs[d.Name]
		if t == nil || d.Confidence < minConfidence {
			continue
		}
		for _, c := range t.Checks {
			if !seen[c.Path] {
				seen[c.Path] = true
				out = append(out, PlannedCheck{Tech: d.Name, Check: c})
			}
		}
	}
	return out
}

// Confirm reports whether an answer confirms the check, with the matched
// text as evidence.
func (c Check) Confirm(status int, body []byte) (string, bool) {
	ok := false
	if len(c.Status) == 0 {
		ok = status == 200
	}
	for _, s := range c.Status {
		ok = ok || s == status
	}
	if !ok || c.re == nil {
		return "", false
	}
	if len(body) > maxHTML {
		body = body[:maxHTML]
	}
	m := c.re.Find(body)
	if m == nil {
		return "", false
	}
	return short(string(m)), true
}

// ResolvePath joins a check path to the scan's base URL (which may have a
// path of its own, like https://host/app).
func ResolvePath(base, path string) string {
	return strings.TrimRight(base, "/") + path
}
