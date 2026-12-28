package discover

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
)

func TestSourceMapRef(t *testing.T) {
	h := http.Header{}
	body := []byte("var a=1;\n//# sourceMappingURL=old.js.map\n//# sourceMappingURL=main.4f2a.js.map\n")
	if got := sourceMapRef(body, h); got != "main.4f2a.js.map" {
		t.Errorf("comment ref = %q", got)
	}
	h.Set("SourceMap", "/maps/main.js.map")
	if got := sourceMapRef(body, h); got != "/maps/main.js.map" {
		t.Errorf("header ref = %q", got)
	}
	if got := sourceMapRef([]byte("var a='//# sourceMappingURL=x' + y;"), http.Header{}); got != "" {
		t.Errorf("a mention inside code is not a reference: %q", got)
	}
}

const sampleMap = `{"version":3,"file":"main.js","sources":["webpack:///./src/api/billing.ts","webpack:///./src/routes/InternalReports.tsx","webpack:///./node_modules/react/index.js","webpack:///webpack/bootstrap"],
"sourcesContent":["export const list = () => fetch('/api/v3/billing/invoices');","const routes=[{path:'internal/reports'}]; get('/api/v3/internal/reports?year=2026')","fetch('/node-module-endpoint')",null],"mappings":"AAAA"}`

func TestMineSourceMap(t *testing.T) {
	sm, raws, routes, ok := mineSourceMap("http://t/main.js.map", []byte(sampleMap))
	if !ok || sm.Sources != 4 || !sm.Embedded {
		t.Fatalf("mine: %+v ok=%v", sm, ok)
	}
	if fmt.Sprint(sm.Files) != "[src/api/billing.ts src/routes/InternalReports.tsx]" {
		t.Errorf("files (library and bundler files left out): %v", sm.Files)
	}
	sort.Strings(raws)
	if fmt.Sprint(raws) != "[/api/v3/billing/invoices /api/v3/internal/reports?year=2026]" {
		t.Errorf("endpoints from the embedded source: %v", raws)
	}
	if !strings.Contains(strings.Join(routes, " "), "/internal/reports") {
		t.Errorf("routes: %v", routes)
	}
	w := strings.Join(WordsFromSourceMap(sm), " ")
	if !strings.Contains(w, "billing") || !strings.Contains(w, "internalreports") || strings.Contains(w, "src") {
		t.Errorf("words: %s", w)
	}
	for _, notMap := range []string{"<!doctype html><html>app shell</html>", `{"version":3}`, `{"error":"not found"}`, ""} {
		if isSourceMap([]byte(notMap)) {
			t.Errorf("%q is not a source map", notMap)
		}
	}
	if !isSourceMap([]byte(")]}'\n" + sampleMap)) {
		t.Error("an XSSI-guarded map is still a map")
	}
	indexed := `{"version":3,"sections":[{"offset":{"line":0,"column":0},"map":{"version":3,"sources":["src/a.ts"],"sourcesContent":["fetch('/api/a')"],"mappings":"A"}}]}`
	if sm, raws, _, ok := mineSourceMap("x", []byte(indexed)); !ok || sm.Sources != 1 || len(raws) != 1 {
		t.Errorf("indexed map: %+v %v", sm, raws)
	}
	inline := "data:application/json;charset=utf-8;base64," + base64.StdEncoding.EncodeToString([]byte(sampleMap))
	if !isSourceMap(parseInlineMap(inline)) {
		t.Error("inline base64 map")
	}
}

func TestChunkRefs(t *testing.T) {
	cra := []byte(`!function(){var r={};o.p="/";o.u=function(e){return"static/js/"+e+"."+{218:"0f3b2a1c",419:"9e8d7c6b"}[e]+".chunk.js"}}();`)
	named := []byte(`o.p="/app/";o.u=e=>"static/js/"+({179:"main",230:"admin-panel"}[e]||e)+"."+{179:"aa11bb22",230:"cc33dd44",301:"ee55ff66"}[e]+".chunk.js";`)
	vite := []byte(`const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["assets/Dashboard-9f8e7d6c.js","assets/vendor-1a2b3c.js"])))=>i.map(i=>d[i]);
const About=()=>import("./About-4f2a9c1e.js");`)
	next := []byte(`self.__BUILD_MANIFEST={"/":["static/chunks/pages/index-11aa.js"],"/admin/users":["static/chunks/pages/admin/users-22bb.js"],"/blog/[slug]":["static/chunks/pages/blog/[slug]-33cc.js"],"__rewrites":{"afterFiles":[]},"/_error":["static/chunks/pages/_error-44dd.js"]};`)
	for _, c := range []struct {
		name, path string
		body       []byte
		want       []string
	}{
		{"webpack", "/static/js/runtime.js", cra, []string{"/static/js/218.0f3b2a1c.chunk.js", "/static/js/419.9e8d7c6b.chunk.js"}},
		{"webpack named", "/app/static/js/runtime.js", named, []string{"/app/static/js/main.aa11bb22.chunk.js", "/app/static/js/admin-panel.cc33dd44.chunk.js", "/app/static/js/301.ee55ff66.chunk.js"}},
		{"vite", "/assets/index-a1b2c3d4.js", vite, []string{"/assets/Dashboard-9f8e7d6c.js", "/assets/vendor-1a2b3c.js", "./About-4f2a9c1e.js"}},
		{"next", "/_next/static/abc/_buildManifest.js", next, []string{"/_next/static/chunks/pages/admin/users-22bb.js"}},
	} {
		got := strings.Join(chunkRefs(c.path, c.body), " ")
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %s missing from %s", c.name, w, got)
			}
		}
	}
	pages, templates, chunks := nextManifest(next)
	if fmt.Sprint(pages) != "[/ /admin/users]" || fmt.Sprint(templates) != "[/blog/[slug]]" || len(chunks) != 4 {
		t.Errorf("next manifest: pages %v templates %v chunks %v", pages, templates, chunks)
	}
	html := []byte(`<script id="__NEXT_DATA__" type="application/json">{"props":{},"buildId":"Xy_12-ab"}</script>`)
	if got := nextManifestURLs(html); len(got) != 2 || got[0] != "/_next/static/Xy_12-ab/_buildManifest.js" {
		t.Errorf("next manifest urls: %v", got)
	}
}

// End to end: a bundle that names its lazy chunks and its source map; the
// endpoints only exist in a chunk and in the map's embedded source. The
// SPA answers every unknown path (including guessed .map files) with its
// shell, which must not be reported as a source map.
func TestCrawlMinesChunksAndSourceMaps(t *testing.T) {
	const shell = `<!doctype html><html><head><script src="/static/js/main.js"></script><script src="/static/js/runtime.js"></script></head><body><div id="root"></div></body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/static/js/main.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, "console.log('main');\n//# sourceMappingURL=main.js.map\n")
		case "/static/js/main.js.map":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, sampleMap)
		case "/static/js/runtime.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `o.p="/";o.u=e=>"static/js/"+e+"."+{7:"ab12cd34"}[e]+".chunk.js";`)
		case "/static/js/7.ab12cd34.chunk.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `fetch("/api/v3/admin/audit-log")`)
		case "/api/v3/admin/audit-log", "/api/v3/billing/invoices", "/api/v3/internal/reports":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"ok":true}`)
		default:
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, shell) // catch-all, including /static/js/runtime.js.map
		}
	}))
	defer srv.Close()
	results, stats := CrawlOpts(context.Background(), testEngine(), srv.URL, CrawlConfig{MaxDepth: 2, MaxPages: 100})
	got := map[string]bool{}
	for _, r := range results {
		got[strings.TrimPrefix(r.URL, srv.URL)] = true
	}
	for _, want := range []string{"/static/js/7.ab12cd34.chunk.js", "/api/v3/admin/audit-log", "/static/js/main.js.map", "/api/v3/billing/invoices", "/api/v3/internal/reports?year=2026"} {
		if !got[want] {
			t.Errorf("%s not found; crawled %v", want, got)
		}
	}
	if got["/static/js/runtime.js.map"] || got["/static/js/7.ab12cd34.chunk.js.map"] {
		t.Error("the catch-all page answering a guessed .map must not be reported")
	}
	if len(stats.SourceMaps) != 1 || stats.SourceMaps[0].Sources != 4 || stats.Chunks < 1 {
		t.Errorf("stats: maps %+v chunks %d", stats.SourceMaps, stats.Chunks)
	}
	if f := ClassifySourceMaps(stats.SourceMaps); len(f) != 1 || f[0].Severity != "medium" || f[0].Type != "source-map" {
		t.Errorf("security finding: %+v", f)
	}
}

// Requests a browser saw while rendering become crawl targets (GET) and
// API calls (all of them, writes included, without sending the writes).
func TestCrawlUsesBrowserRequests(t *testing.T) {
	var posts int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			posts++
		}
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body><div id=app></div></body></html>`)
		case "/api/v2/profile", "/api/v2/flags":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"ok":1}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	fake := func(ctx context.Context, u string) (Rendered, error) {
		return Rendered{DOM: []byte("<html></html>"), Requests: []BrowserRequest{
			{URL: srv.URL + "/api/v2/profile", Method: "GET", Type: "Fetch", Status: 200},
			{URL: srv.URL + "/api/v2/flags?env=prod", Method: "GET", Type: "XHR", Status: 200},
			{URL: srv.URL + "/api/track", Method: "POST", Type: "Fetch", Blocked: true},
			{URL: "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/live", Method: "GET", Type: "WebSocket"},
			{URL: "http://other.invalid/x", Method: "GET", Type: "Fetch", Blocked: true},
		}}, nil
	}
	results, stats := CrawlOpts(context.Background(), testEngine(), srv.URL, CrawlConfig{MaxDepth: 2, MaxPages: 50, Render: fake})
	got := map[string]bool{}
	for _, r := range results {
		got[strings.TrimPrefix(r.URL, srv.URL)] = true
	}
	if !got["/api/v2/profile"] || !got["/api/v2/flags?env=prod"] {
		t.Errorf("browser GETs not crawled: %v", got)
	}
	if posts != 0 || got["/api/track"] {
		t.Errorf("the blocked write must not be sent (%d non-GET requests)", posts)
	}
	calls := map[string]bool{}
	for _, c := range stats.APICalls {
		calls[c.Method+" "+strings.TrimPrefix(strings.TrimPrefix(c.URL, srv.URL), "ws"+strings.TrimPrefix(srv.URL, "http"))] = true
	}
	for _, want := range []string{"GET /api/v2/profile", "GET /api/v2/flags?env=prod", "POST /api/track", "GET /ws/live"} {
		if !calls[want] {
			t.Errorf("API call %q not listed: %v", want, calls)
		}
	}
	if len(stats.APICalls) != 4 {
		t.Errorf("an off-host call must not be listed: %d calls", len(stats.APICalls))
	}
}

func TestSourceMapIgnoresImportSpecifiers(t *testing.T) {
	src := `import { routes } from './router/routes';
const helper = require("../lib/helper");
export const load = () => fetch("./data/config.json");
export const flags = () => fetch("/api/internal/flags");`
	body, _ := json.Marshal(map[string]any{"version": 3, "mappings": "AAAA", "sources": []string{"src/main.ts"}, "sourcesContent": []string{src}})
	_, raws, _, ok := mineSourceMap("http://t/app.js.map", body)
	if !ok {
		t.Fatal("not parsed")
	}
	got := strings.Join(raws, " ")
	for _, bad := range []string{"router/routes", "lib/helper"} {
		if strings.Contains(got, bad) {
			t.Errorf("import specifier %s mined as an endpoint: %s", bad, got)
		}
	}
	for _, want := range []string{"/api/internal/flags", "./data/config.json"} {
		if !strings.Contains(got, want) {
			t.Errorf("%s missing: %s", want, got)
		}
	}
}

// The same URL called as a GraphQL query (sent) and a mutation (blocked)
// is two API calls, whichever the browser reported first.
func TestCrawlKeepsQueryAndBlockedMutationApart(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><body>app</body></html>")
	}))
	defer srv.Close()
	for _, order := range [][]BrowserRequest{
		{{URL: srv.URL + "/graphql", Method: "POST", Type: "Fetch", GraphQL: "query", Status: 200}, {URL: srv.URL + "/graphql", Method: "POST", Type: "Fetch", GraphQL: "mutation", Blocked: true}},
		{{URL: srv.URL + "/graphql", Method: "POST", Type: "Fetch", GraphQL: "mutation", Blocked: true}, {URL: srv.URL + "/graphql", Method: "POST", Type: "Fetch", GraphQL: "query", Status: 200}},
	} {
		reqs := order
		render := func(ctx context.Context, pageURL string) (Rendered, error) {
			return Rendered{DOM: []byte("<html><body>app</body></html>"), Requests: reqs}, nil
		}
		_, stats := CrawlOpts(context.Background(), testEngine(), srv.URL, CrawlConfig{MaxDepth: 1, MaxPages: 5, Render: render})
		var got []string
		for _, a := range stats.APICalls {
			got = append(got, fmt.Sprint(a.GraphQL, a.Blocked))
		}
		if len(stats.APICalls) != 2 {
			t.Errorf("order %v: api calls %v", order[0].GraphQL, got)
		}
	}
}
