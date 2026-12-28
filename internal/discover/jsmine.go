package discover

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/securewithharshitrajput/hellhound/internal/wordlist"
)

// JavaScript bundle mining beyond the endpoints written in a script:
//
//   - source maps (.js.map): the original file tree of the app and, when
//     the map embeds it, the original source code, where API paths and
//     route tables are written plainly;
//   - lazy-loaded chunks: bundlers split an app into chunks fetched only
//     when a route is opened, so their endpoints never appear in the first
//     page. Webpack's chunk-name table, Vite's dynamic imports and
//     preload lists, and Next.js's build manifest name them all.

const (
	// maxSourceMapBody bounds a source map read from the target.
	maxSourceMapBody = 16 << 20
	// maxSourcesScanned bounds the embedded source scanned per map.
	maxSourcesScanned = 32 << 20
	// maxChunksPerScript bounds the chunk URLs one script can contribute.
	maxChunksPerScript = 500
	// maxMapSources bounds the source file names kept per map.
	maxMapSources = 5000
)

var (
	// sourceMappingRe: the last "//# sourceMappingURL=" comment of a script
	// ("//@" is the older form).
	sourceMappingRe = regexp.MustCompile(`(?m)//[#@]\s*sourceMappingURL=\s*(\S+)\s*$`)

	// webpackChunkRe: webpack's chunk file name function, e.g.
	//   "static/js/"+e+"."+{218:"0f3b2a1c"}[e]+".chunk.js"
	//   "static/js/"+({179:"main"}[e]||e)+"."+{179:"aa11"}[e]+".chunk.js"
	webpackChunkRe = regexp.MustCompile(`["']([^"'\s]{0,100})["']\s*\+\s*(?:\(\s*\{([^{}]*)\}\s*\[\s*\w+\s*\]\s*\|\|\s*\w+\s*\)|\w+)\s*\+\s*["']([^"'\s]{0,20})["']\s*\+\s*\{([^{}]+)\}\s*\[\s*\w+\s*\]\s*\+\s*["']([^"'\s]{0,40}\.m?js)["']`)
	// webpackPublicPathRe: __webpack_require__.p = "/app/"
	webpackPublicPathRe = regexp.MustCompile(`\.p\s*=\s*["']([^"'\s]{0,200})["']`)
	// chunkMapEntryRe: one id:"value" entry of a chunk table.
	chunkMapEntryRe = regexp.MustCompile(`(?:^|,)\s*(?:"([^"]{1,100})"|'([^']{1,100})'|([\w$]{1,100}))\s*:\s*["']([^"'\s]{1,200})["']`)

	// jsFileRe: a quoted script path, as dynamic imports and preload lists
	// write them: "./About-4f2a9c.js", "/assets/x.js", "assets/x.js",
	// "static/chunks/pages/admin-9f.js".
	jsFileRe = regexp.MustCompile("[\"'`]((?:\\.{1,2}/|/)?(?:[A-Za-z0-9_@.\\-]+/){0,8}[A-Za-z0-9_@.\\-\\[\\]]+\\.m?js)[\"'`]")

	// nextManifestRouteRe: the page keys of Next.js's _buildManifest.js.
	nextManifestRouteRe = regexp.MustCompile(`["'](/[^"'\s]{0,200})["']\s*:\s*\[`)
	// nextBuildIDRe: the build id in __NEXT_DATA__.
	nextBuildIDRe = regexp.MustCompile(`"buildId"\s*:\s*"([A-Za-z0-9_\-]{1,100})"`)
)

// sourceMapRef returns where a script's source map is: its SourceMap /
// X-SourceMap header, or its sourceMappingURL comment. Inline (data:) maps
// are returned as they are, for parseInlineMap.
func sourceMapRef(body []byte, h http.Header) string {
	for _, k := range []string{"SourceMap", "X-SourceMap"} {
		if v := strings.TrimSpace(h.Get(k)); v != "" {
			return v
		}
	}
	// The comment is at the end; look only there, so a huge bundle is not
	// scanned twice.
	tail := body
	if len(tail) > 4096 {
		tail = tail[len(tail)-4096:]
	}
	ms := sourceMappingRe.FindAllSubmatch(tail, -1)
	if len(ms) == 0 {
		return ""
	}
	return string(ms[len(ms)-1][1])
}

// SourceMap is what one exposed source map revealed.
type SourceMap struct {
	URL       string   `json:"url"`
	Sources   int      `json:"sources"`             // original files listed
	Files     []string `json:"files,omitempty"`     // a sample of them
	Endpoints []string `json:"endpoints,omitempty"` // API paths in the embedded source
	Embedded  bool     `json:"embedded"`            // the map carries the original source code
}

type sourceMapDoc struct {
	Version        int       `json:"version"`
	Sources        []string  `json:"sources"`
	SourcesContent []*string `json:"sourcesContent"`
	Mappings       *string   `json:"mappings"`
	Sections       []struct {
		Map *sourceMapDoc `json:"map"`
	} `json:"sections"`
}

// isSourceMap reports whether body parses as a source map (a version 3
// document with mappings or sections), so a site's catch-all HTML page
// answering "/app.js.map" is never taken for one.
func isSourceMap(body []byte) bool {
	_, ok := parseSourceMap(body)
	return ok
}

// parseSourceMap reads a source map, flattening an indexed map's sections.
func parseSourceMap(body []byte) (*sourceMapDoc, bool) {
	b := bytes.TrimSpace(body)
	b = bytes.TrimSpace(bytes.TrimPrefix(b, []byte(")]}'"))) // XSSI guard some servers prepend
	if len(b) == 0 || b[0] != '{' {
		return nil, false
	}
	var d sourceMapDoc
	if json.Unmarshal(b, &d) != nil || d.Version != 3 {
		return nil, false
	}
	if d.Mappings == nil && len(d.Sections) == 0 {
		return nil, false
	}
	for _, s := range d.Sections {
		if s.Map != nil {
			d.Sources = append(d.Sources, s.Map.Sources...)
			d.SourcesContent = append(d.SourcesContent, s.Map.SourcesContent...)
		}
	}
	return &d, true
}

// parseInlineMap decodes a data: URI source map.
func parseInlineMap(ref string) []byte {
	rest, ok := strings.CutPrefix(ref, "data:")
	if !ok {
		return nil
	}
	meta, data, ok := strings.Cut(rest, ",")
	if !ok || len(data) > maxSourceMapBody*4/3 {
		return nil
	}
	if strings.HasSuffix(meta, ";base64") {
		b, err := base64.StdEncoding.DecodeString(data)
		if err != nil {
			return nil
		}
		return b
	}
	s, err := url.PathUnescape(data)
	if err != nil {
		return nil
	}
	return []byte(s)
}

// mineSourceMap extracts the original files, endpoints and routes of a
// source map. raws are the request paths worth crawling.
// isModuleSpecifier reports whether e appears in the original source only
// as what an import or require names ("./router/routes"): a file of the
// build, not a URL the app requests.
func isModuleSpecifier(e string, src []byte) bool {
	if !strings.HasPrefix(e, "./") && !strings.HasPrefix(e, "../") && strings.HasPrefix(e, "/") {
		return false
	}
	for _, q := range []string{"'", `"`, "`"} {
		lit := []byte(q + e + q)
		for off := 0; ; {
			i := bytes.Index(src[off:], lit)
			if i < 0 {
				break
			}
			i += off
			before := strings.TrimRight(string(src[max(0, i-40):i]), " \t(")
			if !strings.HasSuffix(before, "from") && !strings.HasSuffix(before, "import") && !strings.HasSuffix(before, "require") {
				return false // used as a URL somewhere
			}
			off = i + len(lit)
		}
	}
	return true
}

func mineSourceMap(mapURL string, body []byte) (sm SourceMap, raws, routes []string, ok bool) {
	d, ok := parseSourceMap(body)
	if !ok {
		return sm, nil, nil, false
	}
	sm.URL = mapURL
	sm.Sources = len(d.Sources)
	seen := map[string]bool{}
	for _, s := range d.Sources {
		f := cleanSourcePath(s)
		if f == "" || seen[f] || strings.Contains(f, "node_modules/") || strings.HasPrefix(f, "webpack/") {
			continue
		}
		seen[f] = true
		if len(sm.Files) < maxMapSources {
			sm.Files = append(sm.Files, f)
		}
	}
	sort.Strings(sm.Files)
	scanned := 0
	epSeen := map[string]bool{}
	for i, c := range d.SourcesContent {
		if c == nil || scanned >= maxSourcesScanned {
			continue
		}
		if i < len(d.Sources) && strings.Contains(d.Sources[i], "node_modules/") {
			continue // library code: its strings are the library's, not the app's
		}
		sm.Embedded = true
		src := []byte(*c)
		if scanned+len(src) > maxSourcesScanned {
			src = src[:maxSourcesScanned-scanned]
		}
		scanned += len(src)
		for _, e := range jsEndpoints(src) {
			if isModuleSpecifier(e, src) {
				continue
			}
			if !epSeen[e] {
				epSeen[e] = true
				raws = append(raws, e)
				if strings.HasPrefix(e, "/") && len(sm.Endpoints) < 200 {
					sm.Endpoints = append(sm.Endpoints, e)
				}
			}
		}
		routes = append(routes, wordlist.RouteDefs(src)...)
	}
	sort.Strings(sm.Endpoints)
	return sm, raws, routes, true
}

// cleanSourcePath turns a map's source name ("webpack:///./src/api/x.ts",
// "../src/routes/Admin.tsx") into a plain relative path.
func cleanSourcePath(s string) string {
	for _, p := range []string{"webpack:///", "webpack://", "vite:///", "file://", "turbopack:///", "rollup://"} {
		if strings.HasPrefix(s, p) {
			s = s[len(p):]
			break
		}
	}
	if i := strings.IndexByte(s, '?'); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimLeft(s, "./")
	for strings.HasPrefix(s, "../") {
		s = s[3:]
	}
	if s == "" || len(s) > 300 || strings.ContainsAny(s, " \t\r\n") {
		return ""
	}
	if i := strings.Index(s, "/"); i > 0 && strings.HasPrefix(s, "_N_E/") {
		s = s[i+1:] // Next.js namespace
	}
	return path.Clean(s)
}

// WordsFromSourceMap returns directory and file base names of a map's
// original files: the app's own vocabulary ("billing", "AdminPanel").
func WordsFromSourceMap(sm SourceMap) []string {
	seen := map[string]bool{}
	var out []string
	add := func(w string) {
		w = strings.ToLower(strings.TrimSpace(w))
		if len(w) < 3 || len(w) > 40 || seen[w] || w == "src" || w == "index" || w == "components" {
			return
		}
		seen[w] = true
		out = append(out, w)
	}
	for _, f := range sm.Files {
		for _, seg := range strings.Split(f, "/") {
			if i := strings.IndexByte(seg, '.'); i > 0 {
				seg = seg[:i]
			}
			add(seg)
		}
	}
	return out
}

// chunkRefs returns the lazy-loaded chunks a script names, as paths the
// crawl can request: absolute ("/static/js/12.ab.chunk.js") or relative to
// the script ("./About-4f2a.js").
func chunkRefs(scriptPath string, body []byte) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if s == "" || seen[s] || len(out) >= maxChunksPerScript {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	next := strings.Contains(scriptPath, "/_next/")

	// Webpack's chunk table.
	pub := "/"
	if m := webpackPublicPathRe.FindSubmatch(body); m != nil {
		if p := string(m[1]); strings.HasPrefix(p, "/") {
			pub = p
		}
	}
	if next {
		pub = "/_next/"
	}
	if !strings.HasSuffix(pub, "/") {
		pub += "/"
	}
	for _, m := range webpackChunkRe.FindAllSubmatch(body, 20) {
		prefix, names, mid, hashes, suffix := string(m[1]), parseChunkTable(m[2]), string(m[3]), parseChunkTable(m[4]), string(m[5])
		ids := make([]string, 0, len(hashes))
		for id := range hashes {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			name := id
			if n, ok := names[id]; ok {
				name = n
			}
			add(resolveChunk(pub, prefix+name+mid+hashes[id]+suffix))
		}
	}

	// Dynamic imports, preload lists (Vite's __vite__mapDeps) and Next.js
	// chunk paths.
	for _, m := range jsFileRe.FindAllSubmatch(body, 5000) {
		s := string(m[1])
		switch {
		case strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../"):
			add(s) // relative to this script
		case strings.HasPrefix(s, "/"):
			if strings.Count(s, "/") >= 2 {
				add(s)
			}
		case strings.HasPrefix(s, "static/chunks/") || strings.HasPrefix(s, "static/css/"):
			add("/_next/" + s)
		case strings.HasPrefix(s, "assets/") || strings.HasPrefix(s, "static/js/") || strings.HasPrefix(s, "js/") || strings.HasPrefix(s, "chunks/"):
			add(resolveChunk(pub, s))
		}
	}
	return out
}

func resolveChunk(pub, rel string) string {
	if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "http") {
		return rel
	}
	return pub + rel
}

// parseChunkTable reads `12:"ab12cd",34:"ef56"` (or quoted keys).
func parseChunkTable(b []byte) map[string]string {
	out := map[string]string{}
	for _, m := range chunkMapEntryRe.FindAllSubmatch(b, maxChunksPerScript) {
		k := string(m[1]) + string(m[2]) + string(m[3])
		out[k] = string(m[4])
	}
	return out
}

// nextManifest reads a Next.js _buildManifest.js: its page routes (server
// pages, crawlable when concrete) and the chunks behind them.
func nextManifest(body []byte) (pages, templates, chunks []string) {
	seen := map[string]bool{}
	for _, m := range nextManifestRouteRe.FindAllSubmatch(body, 5000) {
		r := string(m[1])
		if seen[r] || strings.HasPrefix(r, "/_") {
			continue
		}
		seen[r] = true
		if strings.ContainsAny(r, "[]") {
			templates = append(templates, r)
		} else {
			pages = append(pages, r)
		}
	}
	for _, m := range jsFileRe.FindAllSubmatch(body, 5000) {
		if s := string(m[1]); strings.HasPrefix(s, "static/") && !seen[s] {
			seen[s] = true
			chunks = append(chunks, "/_next/"+s)
		}
	}
	return pages, templates, chunks
}

// nextManifestURLs returns the build-manifest scripts of a Next.js page,
// found through the build id in its __NEXT_DATA__.
func nextManifestURLs(html []byte) []string {
	m := nextBuildIDRe.FindSubmatch(html)
	if m == nil || !bytes.Contains(html, []byte("__NEXT_DATA__")) {
		return nil
	}
	id := string(m[1])
	return []string{"/_next/static/" + id + "/_buildManifest.js", "/_next/static/" + id + "/_ssgManifest.js"}
}

// ClassifySourceMaps reports exposed source maps: they hand out the
// application's original source.
func ClassifySourceMaps(maps []SourceMap) []SecurityFinding {
	var out []SecurityFinding
	for _, m := range maps {
		desc := "source map exposed: it lists the application's original source files"
		sev := "low"
		if m.Embedded {
			desc = "source map exposed with the original source code embedded — review it for API routes, internal hosts, feature flags and secrets"
			sev = "medium"
		}
		ev := ""
		if len(m.Files) > 0 {
			n := min(len(m.Files), 5)
			ev = strings.Join(m.Files[:n], ", ")
			if len(m.Files) > n {
				ev += ", …"
			}
		}
		out = append(out, SecurityFinding{Type: "source-map", Severity: sev, URL: m.URL, Description: desc, Evidence: ev})
	}
	return out
}

// WordsFromCrawlStats returns fuzz words from what the browser and the
// bundle miner saw: path segments and query parameter names of the API
// calls (writes included: their paths exist even though they were not
// sent), and the app's own file and directory names from source maps.
func WordsFromCrawlStats(s CrawlStats) []string {
	seen := map[string]bool{}
	var out []string
	add := func(w string) {
		if w == "" || len(w) > 64 || strings.ContainsAny(w, ".{}[]:$ ") || seen[w] || isIDSegment(w) {
			return
		}
		seen[w] = true
		out = append(out, w)
	}
	for _, c := range s.APICalls {
		u, err := url.Parse(c.URL)
		if err != nil {
			continue
		}
		for _, seg := range strings.Split(strings.Trim(u.Path, "/"), "/") {
			add(seg)
		}
		for name := range u.Query() {
			add(name)
		}
	}
	for _, m := range s.SourceMaps {
		for _, w := range WordsFromSourceMap(m) {
			add(w)
		}
	}
	return out
}
