// Package testsites holds deterministic local web applications with a
// known ground truth, used by the benchmark (bench/) and the manual test
// server (testserver/). They exist to measure recon tools; never expose
// them on a network.
package testsites

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// SpaDeep is a single-page application built the way modern bundlers ship
// them, where most of the attack surface is invisible to a fuzzer and to a
// crawler that only reads HTML:
//
//   - a Vite-style entry with a dynamically imported chunk, and a
//     webpack runtime whose chunk table names two lazy chunks — each chunk
//     holds API endpoints found nowhere else;
//   - an exposed source map whose embedded original source holds an
//     internal API and a hidden route;
//   - API calls built at run time (no endpoint string in any file), one of
//     them fired only after a client-side route change — only a real
//     browser sees them;
//   - a GraphQL query, a WebSocket, and two writes (a POST and a GraphQL
//     mutation) that a read-only browser must block, not send;
//   - a catch-all: every unknown path answers 200 with the app shell.
type SpaDeep struct {
	writes atomic.Int64
	mu     sync.Mutex
	log    []string
}

// Writes counts write requests that reached the server — a POST, PUT,
// PATCH or DELETE to the API, or a GraphQL mutation: a read-only scanner
// must leave it at zero.
func (s *SpaDeep) Writes() int64 { return s.writes.Load() }

// WriteLog lists the writes received ("POST /api/telemetry").
func (s *SpaDeep) WriteLog() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.log...)
}

// gqlMutationRe matches a GraphQL document whose operation is a mutation
// (not a query that merely names the mutation type, like introspection).
var gqlMutationRe = regexp.MustCompile(`(?s)^\s*(#[^\n]*\n\s*)*mutation\b`)

// SpaDeepTruth is what a thorough tool should report, and how each can be
// found: "chunk" (lazy bundle chunk), "sourcemap" (source map content),
// "browser" (only a browser running the app sees it), "fuzz".
var SpaDeepTruth = map[string]string{
	"/assets/index-4f2a9c.js.map":   "sourcemap", // the exposed map itself
	"/assets/AdminPanel-9f8e7d.js":  "chunk",     // Vite dynamic import
	"/static/js/12.4f2a1b.chunk.js": "chunk",     // webpack chunk table
	"/static/js/37.c0de99.chunk.js": "chunk",
	"/api/v2/reports/export":        "chunk",     // only inside chunk 12
	"/api/v2/billing/invoices":      "chunk",     // only inside chunk 37
	"/api/admin/impersonate":        "chunk",     // only inside AdminPanel
	"/api/internal/feature-flags":   "sourcemap", // only in the original source
	"/admin/feature-flags":          "sourcemap", // a route defined only in the original source
	"/api/session/whoami":           "browser",   // URL assembled at run time
	"/api/v2/reports/summary":       "browser",   // fired only after navigating to /reports
	"/graphql":                      "browser",
	"/ws/live":                      "browser",
	"/api/telemetry":                "browser", // a POST: seen and blocked, never sent
	"/api":                          "fuzz",
}

// SpaDeepNeutral are real but unremarkable paths.
var SpaDeepNeutral = []string{"/", "/assets/", "/static/", "/reports", "/settings", "/robots.txt", "/favicon.ico", "/index.html"}

const spaShell = `<!doctype html><html><head><meta charset="utf-8"><title>Northwind Console</title>
<script type="module" crossorigin src="/assets/index-4f2a9c.js"></script>
<script src="/static/js/runtime.8c1d.js"></script>
</head><body><div id="app"><nav><a href="/" data-link>Home</a> <a href="/reports" data-link>Reports</a> <a href="/settings" data-link>Settings</a></nav><main>Loading…</main></div></body></html>`

// The entry bundle. No API path appears as a whole string: the router and
// the API client assemble them, as minified bundles often do.
const spaEntry = `const p=(...a)=>"/"+a.join("/");
const api=(...a)=>fetch(p("api",...a),{credentials:"include"}).then(r=>r.json()).catch(()=>null);
const views={"/":()=>"Welcome back","/reports":()=>{api("v2","reports","summary?range=30d");return "Reports"},"/settings":()=>"Settings"};
function render(){const v=views[location.pathname]||(()=>"Not found");document.querySelector("main").textContent=v()}
document.addEventListener("click",e=>{const a=e.target.closest("a[data-link]");if(a){e.preventDefault();history.pushState(null,"",a.getAttribute("href"));render()}});
window.addEventListener("popstate",render);
api("session","whoami");
fetch(p("graphql"),{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({query:"query Viewer { viewer { id name } }"})}).catch(()=>null);
fetch(p("graphql"),{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({query:"mutation Seen { markSeen(id: 1) }"})}).catch(()=>null);
navigator.sendBeacon ? fetch(p("api","telemetry"),{method:"POST",body:"{\"ev\":\"boot\"}"}).catch(()=>null) : 0;
try{const ws=new WebSocket((location.protocol==="https:"?"wss://":"ws://")+location.host+p("ws","live"));ws.onerror=()=>{}}catch(e){}
if(location.hash==="#admin"){import("./AdminPanel-9f8e7d.js")}
render();
//# sourceMappingURL=index-4f2a9c.js.map
`

// The original source the map embeds.
const spaOriginalClient = `// src/api/client.ts
export const flags = () => fetch("/api/internal/feature-flags", { credentials: "include" });
export const whoami = () => fetch(["", "api", "session", "whoami"].join("/"));
`
const spaOriginalRoutes = `// src/router/routes.ts
export const routes = [
  { path: "/", component: () => import("../views/Home.vue") },
  { path: "/reports", component: () => import("../views/Reports.vue") },
  { path: "/admin/feature-flags", component: () => import("../views/admin/Flags.vue"), meta: { role: "admin" } },
];
`

func spaSourceMap() string {
	m := map[string]any{
		"version":        3,
		"file":           "index-4f2a9c.js",
		"sources":        []string{"../src/main.ts", "../src/api/client.ts", "../src/router/routes.ts", "../node_modules/vue/dist/vue.runtime.esm-bundler.js"},
		"sourcesContent": []string{"import { routes } from './router/routes';\n", spaOriginalClient, spaOriginalRoutes, "/* vue */"},
		"names":          []string{},
		"mappings":       "AAAA,SAAS",
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// A webpack 5 runtime with its chunk table.
const spaRuntime = `(()=>{"use strict";var e={},r={};function o(t){var n=r[t];if(void 0!==n)return n.exports;var a=r[t]={exports:{}};return e[t](a,a.exports,o),a.exports}
o.p="/static/js/";o.u=e=>""+e+"."+{12:"4f2a1b",37:"c0de99"}[e]+".chunk.js";
o.e=e=>Promise.resolve();})();`

const spaChunk12 = `"use strict";(self.webpackChunknorthwind=self.webpackChunknorthwind||[]).push([[12],{4410:(e,t,n)=>{n.d(t,{x:()=>r});const r=()=>fetch("/api/v2/reports/export?format=csv")}}]);`
const spaChunk37 = `"use strict";(self.webpackChunknorthwind=self.webpackChunknorthwind||[]).push([[37],{902:(e,t,n)=>{n.d(t,{b:()=>r});const r=()=>fetch("/api/v2/billing/invoices?page=1")}}]);`
const spaAdminChunk = `export default{name:"AdminPanel",setup(){return{go:id=>fetch("/api/admin/impersonate?user="+id)}}};`

func jsonReply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// NewSpaDeep returns the spa-deep handler.
func NewSpaDeep() (*SpaDeep, http.Handler) {
	s := &SpaDeep{}
	wrote := func(r *http.Request) {
		s.writes.Add(1)
		s.mu.Lock()
		s.log = append(s.log, r.Method+" "+r.URL.Path)
		s.mu.Unlock()
	}
	js := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "application/javascript")
		io.WriteString(w, body)
	}
	return s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case p == "/assets/index-4f2a9c.js":
			js(w, spaEntry)
		case p == "/assets/index-4f2a9c.js.map":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, spaSourceMap())
		case p == "/assets/AdminPanel-9f8e7d.js":
			js(w, spaAdminChunk)
		case p == "/static/js/runtime.8c1d.js":
			js(w, spaRuntime)
		case p == "/static/js/12.4f2a1b.chunk.js":
			js(w, spaChunk12)
		case p == "/static/js/37.c0de99.chunk.js":
			js(w, spaChunk37)
		case p == "/robots.txt":
			io.WriteString(w, "User-agent: *\nAllow: /\n")
		case p == "/ws/live":
			if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				jsonReply(w, 400, map[string]string{"error": "websocket upgrade required"})
				return
			}
			wsAccept(w, r)
		case p == "/graphql":
			if r.Method != http.MethodPost {
				jsonReply(w, 405, map[string]string{"error": "POST a GraphQL query"})
				return
			}
			if !isGraphQLRead(r) {
				wrote(r) // a mutation, or a body that is not a GraphQL request
			}
			jsonReply(w, 200, map[string]any{"data": map[string]any{"viewer": map[string]any{"id": 7, "name": "dana"}}})
		case strings.HasPrefix(p, "/api"):
			spaAPI(w, r, wrote)
		case strings.Contains(p, ".") && !strings.HasSuffix(p, ".html"):
			http.NotFound(w, r) // a missing asset is a real 404, as with most static hosting
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, spaShell) // the SPA fallback
		}
	})
}

// isGraphQLRead reports whether a POST carries a GraphQL query (a read,
// such as introspection) rather than a mutation or some other body.
func isGraphQLRead(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	var doc struct {
		Query string `json:"query"`
	}
	return json.Unmarshal(body, &doc) == nil && strings.TrimSpace(doc.Query) != "" && !gqlMutationRe.MatchString(doc.Query)
}

func spaAPI(w http.ResponseWriter, r *http.Request, wrote func(*http.Request)) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions && !isGraphQLRead(r) {
		wrote(r)
	}
	switch r.URL.Path {
	case "/api", "/api/":
		jsonReply(w, 200, map[string]any{"name": "northwind-api", "version": "2.3.1"})
	case "/api/session/whoami":
		jsonReply(w, 200, map[string]any{"user": "dana", "role": "analyst"})
	case "/api/v2/reports/summary":
		jsonReply(w, 200, map[string]any{"range": r.URL.Query().Get("range"), "rows": 31})
	case "/api/v2/reports/export":
		w.Header().Set("Content-Type", "text/csv")
		io.WriteString(w, "date,total\n2026-12-01,100\n")
	case "/api/v2/billing/invoices":
		jsonReply(w, 200, map[string]any{"invoices": []int{1001, 1002}, "page": 1})
	case "/api/internal/feature-flags":
		jsonReply(w, 200, map[string]any{"beta_export": true, "impersonation": true})
	case "/api/admin/impersonate":
		jsonReply(w, 403, map[string]any{"error": "admin role required"})
	case "/api/telemetry":
		if r.Method == http.MethodPost {
			w.WriteHeader(204)
			return
		}
		jsonReply(w, 405, map[string]string{"error": "POST only"})
	default:
		jsonReply(w, 404, map[string]string{"error": "no such route"})
	}
}

// wsAccept completes a WebSocket handshake and holds the connection open
// briefly, sending nothing.
func wsAccept(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Sec-WebSocket-Key")
	h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	hj, ok := w.(http.Hijacker)
	if !ok || key == "" {
		jsonReply(w, 400, map[string]string{"error": "bad handshake"})
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	fmt.Fprintf(buf, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(h[:]))
	buf.Flush()
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	io.Copy(io.Discard, conn)
}
