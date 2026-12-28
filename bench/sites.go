package main

import (
	"fmt"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/securewithharshitrajput/hellhound/testsites"
)

// site is one benchmark target: a handler with a known ground truth.
//
//   - Truth: paths a good recon tool should report (real, interesting).
//   - Neutral: real but unremarkable paths (home page, static assets,
//     robots.txt...) — reporting them is neither credit nor penalty.
//   - Anything else a tool reports is a false positive.
//
// Every "fuzz" path uses a word from SecLists common.txt, so a wordlist
// fuzzer has a fair chance; "crawl" paths are only reachable by following
// the site's own links, scripts, robots.txt or sitemap.
type site struct {
	Name, About string
	Port        int
	Truth       map[string]string // path -> how it can be found ("fuzz" or "crawl")
	Neutral     []string          // exact paths, or prefixes ending in "/"
	Security    []string          // finding types a classifier should raise
	// FuzzPath, when set, makes this a parameter-fuzzing site: each tool
	// fuzzes this path (with FUZZ in it) using Words, and results are
	// scored by their query string ("id=42") instead of their path.
	FuzzPath string
	// Words2, when set, gives the site a second placeholder (FUZZ2) fuzzed
	// from this list; Mode is the multi-wordlist mode (clusterbomb or
	// pitchfork). FuzzPathFFUF is the same template with ffuf's named
	// keywords (W1, W2) instead of FUZZ/FUZZ2.
	Words2       []string
	Mode         string
	FuzzPathFFUF string
	Words        []string
	// Args are extra arguments per tool (for instance credentials), with
	// {work} replaced by the bench's work directory.
	Args map[string][]string
	// Setup prepares files the Args use (an auth profile), in work.
	Setup func(work string)
	// Note, if set, reports something the site measured during a run
	// (writes that reached it, sessions a tool ended), for the report.
	Note     func() string
	handler  http.Handler
	requests atomic.Int64
	reset    func()
}

func (s *site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.requests.Add(1)
	s.handler.ServeHTTP(w, r)
}

func html(w http.ResponseWriter, code int, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	fmt.Fprintf(w, "<!doctype html><html><head><title>%s</title></head><body>%s</body></html>", title, body)
}

func text(w http.ResponseWriter, ct, body string) {
	w.Header().Set("Content-Type", ct)
	fmt.Fprint(w, body)
}

const apache404 = `<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN"><html><head><title>404 Not Found</title></head><body><h1>Not Found</h1><p>The requested URL was not found on this server.</p><hr><address>Apache/2.4.57 Server</address></body></html>`

// classic: an ordinary server with hard 404s, real directories, a few
// dangerous leftovers and a test copy of the site.
func classicHandler() http.Handler {
	home := `<h1>Acme Corp</h1><p>Welcome to Acme. We build things.</p><a href="/login">Customer login</a>`
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch p {
		case "/":
			html(w, 200, "Acme Corp", home)
		case "/old/":
			html(w, 200, "Acme Corp", home+"<!-- copy of the 2023 site -->")
		case "/admin", "/backup", "/old", "/admin/logs":
			http.Redirect(w, r, p+"/", http.StatusMovedPermanently)
		case "/admin/":
			html(w, 200, "Admin", `<h1>Administration</h1><form method="post" action="/admin/"><input name="user"><input type="password" name="pass"></form>`)
		case "/admin/logs/":
			html(w, 200, "Index of /admin/logs", `<h1>Index of /admin/logs</h1><a href="access.log">access.log</a> <a href="error.log">error.log</a>`)
		case "/backup/":
			html(w, 200, "Index of /backup", `<h1>Index of /backup</h1><a href="db-2024.sql">db-2024.sql</a> <a href="site.tar.gz">site.tar.gz</a>`)
		case "/.env":
			text(w, "text/plain", "APP_ENV=production\nDB_HOST=10.0.0.5\nDB_PASSWORD=hunter2\nAPI_KEY=sk_live_example\n")
		case "/.git/HEAD":
			text(w, "text/plain", "ref: refs/heads/main\n")
		case "/.git/config":
			text(w, "text/plain", "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = git@example.com:acme/site.git\n")
		case "/api":
			text(w, "application/json", `{"service":"acme-api","version":"1.4.2"}`)
		case "/server-status":
			html(w, 200, "Apache Status", `<h1>Apache Server Status for acme.example</h1><p>Server uptime: 12 days</p>`)
		case "/phpinfo.php":
			html(w, 200, "phpinfo()", `<h1>PHP Version 8.1.2</h1><table><tr><td>System</td><td>Linux</td></tr></table>`)
		case "/uploads", "/uploads/":
			html(w, 403, "403 Forbidden", "<h1>Forbidden</h1><p>You don't have permission to access this resource.</p>")
		case "/login":
			html(w, 200, "Sign in", `<h1>Sign in</h1><form method="post" action="/login"><input name="email"><input type="password" name="password"><button>Sign in</button></form>`)
		case "/console":
			w.Header().Set("WWW-Authenticate", `Basic realm="console"`)
			html(w, 401, "401 Unauthorized", "<h1>Unauthorized</h1>")
		default:
			w.Header().Set("Content-Type", "text/html; charset=iso-8859-1")
			w.WriteHeader(404)
			fmt.Fprint(w, apache404)
		}
	})
}

var classicTruth = map[string]string{
	"/admin": "fuzz", "/admin/logs": "fuzz", "/backup": "fuzz", "/.env": "fuzz", "/.git/HEAD": "fuzz",
	"/.git/config": "fuzz", "/api": "fuzz", "/server-status": "fuzz", "/phpinfo.php": "fuzz",
	"/uploads": "fuzz", "/login": "fuzz", "/old": "fuzz", "/console": "fuzz",
}

// shop: every unknown path answers 200 with a "not found" page that echoes
// the path and recommends a random number of random products, with a
// request id and a timestamp — so its size, word count and line count all
// change on every request. This is what defeats size/word/line-based
// auto-calibration.
func shopHandler() http.Handler {
	products := []string{"Blue Mug", "Red Kettle", "Oak Desk", "Steel Lamp", "Wool Rug", "Glass Vase", "Linen Shirt",
		"Canvas Bag", "Leather Belt", "Ceramic Bowl", "Copper Pan", "Bamboo Tray", "Silk Scarf", "Cotton Towel",
		"Iron Skillet", "Walnut Shelf", "Marble Coaster", "Velvet Cushion", "Brass Clock", "Pine Stool"}
	var mu sync.Mutex
	rng := rand.New(rand.NewSource(7))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			html(w, 200, "Shop", `<h1>The Shop</h1><p>Handmade goods.</p><a href="/login">Sign in</a>`)
			return
		case "/admin":
			html(w, 200, "Admin Console", `<h1>Admin console</h1><p>Orders, refunds and staff accounts.</p><form method="post"><input name="u"><input type="password" name="p"></form>`)
			return
		case "/dashboard":
			http.Redirect(w, r, "/login?next=/dashboard", http.StatusFound)
			return
		case "/login":
			html(w, 200, "Sign in", `<h1>Sign in</h1><form method="post" action="/login"><input name="email"><input type="password" name="password"></form>`)
			return
		case "/api":
			text(w, "application/json", `{"status":"ok","version":"2.0"}`)
			return
		case "/debug":
			html(w, 200, "Debug toolbar", `<h1>Debug toolbar</h1><pre>SQL queries: 14  Cache hits: 3  Template: home.html</pre>`)
			return
		case "/internal":
			html(w, 403, "Forbidden", "<h1>403 Forbidden</h1>")
			return
		case "/export":
			text(w, "text/csv", "id,email,total\n1,a@example.com,30\n2,b@example.com,12\n")
			return
		}
		mu.Lock()
		n := 2 + rng.Intn(5)
		picks := make([]string, n)
		for i := range picks {
			picks[i] = fmt.Sprintf("<li>%s &ndash; $%d</li>", products[rng.Intn(len(products))], 5+rng.Intn(200))
		}
		id := rng.Int63()
		mu.Unlock()
		html(w, 200, "Not found – Shop", fmt.Sprintf(`<h1>Sorry, we couldn't find "%s"</h1><p>Request %x at %s</p><h2>You might like</h2><ul>%s</ul>`,
			strings.ReplaceAll(r.URL.Path, "<", "&lt;"), id, time.Now().Format(time.RFC3339Nano), strings.Join(picks, "\n")))
	})
}

var shopTruth = map[string]string{
	"/admin": "fuzz", "/dashboard": "fuzz", "/login": "fuzz", "/api": "fuzz", "/debug": "fuzz",
	"/internal": "fuzz", "/export": "fuzz",
}

// spa: a single-page app. Unknown paths serve the app shell (200, same
// body). Its API and internal endpoints are only named in its JavaScript,
// robots.txt, sitemap, headers, a meta refresh and a form.
func spaHandler() http.Handler {
	shell := `<!doctype html><html><head><title>Acme App</title><link rel="stylesheet" href="/static/app.css"><script defer src="/static/app.js"></script></head>
<body><div id="root"></div><nav><a href="/about">About</a></nav>
<img srcset="/static/logo.png 1x, /static/logo-2x.png 2x" alt="">
<form action="/subscribe" method="post"><input name="email"><button>Subscribe</button></form></body></html>`
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case p == "/":
			w.Header().Set("Link", `</partners>; rel="next"`)
			text(w, "text/html; charset=utf-8", shell)
		case p == "/about":
			html(w, 200, "About", `<meta http-equiv="refresh" content="600; url=/about/team"><h1>About Acme</h1>`)
		case p == "/about/team":
			html(w, 200, "Team", "<h1>Our team</h1>")
		case p == "/partners":
			html(w, 200, "Partners", "<h1>Partners</h1>")
		case p == "/static/app.js":
			text(w, "application/javascript", `const API="/api/v2/orders";function inv(){return fetch("/api/v2/invoices/export")}
const routes=[{path:"settings/billing"}];setInterval(()=>fetch("/internal/healthz"),6e4);`)
		case p == "/static/app.css":
			text(w, "text/css", "body{margin:0}")
		case strings.HasPrefix(p, "/static/") && strings.HasSuffix(p, ".png"):
			text(w, "image/png", "\x89PNG\r\n\x1a\n")
		case p == "/robots.txt":
			text(w, "text/plain", "User-agent: *\nDisallow: /secret-panel\nSitemap: /sitemap.xml\n")
		case p == "/sitemap.xml":
			host := "http://" + r.Host
			text(w, "application/xml", `<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>`+host+`/blog/first-post</loc></url><url><loc>`+host+`/blog/second-post</loc></url></urlset>`)
		case p == "/blog/first-post" || p == "/blog/second-post":
			html(w, 200, "Blog", "<h1>"+p+"</h1>")
		case p == "/secret-panel":
			html(w, 200, "Secret panel", "<h1>Internal secret panel</h1>")
		case p == "/subscribe":
			if r.Method == http.MethodPost {
				html(w, 200, "Thanks", "<p>Subscribed</p>")
				return
			}
			w.Header().Set("Allow", "POST")
			html(w, 405, "Method Not Allowed", "<h1>405</h1>")
		case p == "/api":
			text(w, "application/json", `{"service":"acme","docs":"/api/v2"}`)
		case p == "/api/v2/orders":
			text(w, "application/json", `[{"id":1,"total":30}]`)
		case p == "/api/v2/invoices/export":
			text(w, "application/json", `{"export":"queued"}`)
		case p == "/internal/healthz":
			text(w, "text/plain", "ok")
		case strings.HasPrefix(p, "/api/"):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(404)
			fmt.Fprint(w, `{"error":"not found"}`)
		default:
			text(w, "text/html; charset=utf-8", shell) // SPA fallback
		}
	})
}

var spaTruth = map[string]string{
	"/about": "crawl", "/about/team": "crawl", "/partners": "crawl", "/api/v2/orders": "crawl",
	"/api/v2/invoices/export": "crawl", "/internal/healthz": "crawl", "/secret-panel": "crawl",
	"/blog/first-post": "crawl", "/blog/second-post": "crawl", "/subscribe": "crawl", "/api": "fuzz",
}

// limited: the classic site behind a rate limiter that answers 429 (with
// Retry-After) above 40 requests a second, like most WAFs and API gateways.
func limitedHandler() (http.Handler, func()) {
	inner := classicHandler()
	var mu sync.Mutex
	var window time.Time
	count := 0
	reset := func() { mu.Lock(); window, count = time.Time{}, 0; mu.Unlock() }
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		now := time.Now()
		if now.Sub(window) >= time.Second {
			window, count = now, 0
		}
		count++
		over := count > 40
		mu.Unlock()
		if over {
			w.Header().Set("Retry-After", "1")
			html(w, 429, "Too Many Requests", "<h1>Slow down</h1>")
			return
		}
		inner.ServeHTTP(w, r)
	}), reset
}

// api: a JSON API where an unknown id answers 200 with an error object
// carrying a random request id and a timestamp, so its size changes on
// every request.
func apiHandler() http.Handler {
	valid := map[string]string{"7": "alice", "42": "bob", "1337": "root", "4096": "svc-backup"}
	var mu sync.Mutex
	rng := rand.New(rand.NewSource(11))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/api/user" {
			w.WriteHeader(404)
			fmt.Fprint(w, `{"error":"no such route"}`)
			return
		}
		id := r.URL.Query().Get("id")
		if name, ok := valid[id]; ok {
			fmt.Fprintf(w, `{"id":%s,"name":"%s","email":"%s@example.com","role":"user"}`, id, name, name)
			return
		}
		mu.Lock()
		rid := rng.Int63n(1 << uint(20+rng.Intn(40)))
		mu.Unlock()
		fmt.Fprintf(w, `{"error":"user %s not found","request_id":"%x","ts":"%s"}`, id, rid, time.Now().Format(time.RFC3339Nano))
	})
}

func ids(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprint(i + 1)
	}
	return out
}

// multiHandler is a two-parameter API: only a specific (user, role) pair is
// valid, so a single-wordlist scan cannot enumerate it. Misses are 200 JSON
// with a random id, like apiHandler's.
func multiHandler() http.Handler {
	valid := map[string]bool{"admin/root": true, "bob/user": true, "carol/admin": true}
	var mu sync.Mutex
	rng := rand.New(rand.NewSource(29))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/api/access" {
			w.WriteHeader(404)
			fmt.Fprint(w, `{"error":"no such route"}`)
			return
		}
		u, role := r.URL.Query().Get("u"), r.URL.Query().Get("r")
		if valid[u+"/"+role] {
			fmt.Fprintf(w, `{"user":%q,"role":%q,"found":true}`, u, role)
			return
		}
		mu.Lock()
		rid := rng.Int63n(1 << uint(20+rng.Intn(40)))
		mu.Unlock()
		fmt.Fprintf(w, `{"error":"no such access pair","request_id":"%x","ts":"%s"}`, rid, time.Now().Format(time.RFC3339Nano))
	})
}

func userWords() []string {
	return []string{"admin", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy", "mallory", "oscar", "peggy", "trent", "victor", "walter"}
}

func roleWords() []string {
	return []string{"root", "user", "admin", "auditor", "guest", "support", "operator", "viewer", "billing", "deploy", "qa", "readonly"}
}

func buildSites() []*site {
	limited, resetLimiter := limitedHandler()
	spa, spaDeep := testsites.NewSpaDeep()
	var spaBase int64
	app := testsites.NewAuthApp(1500, 200, 0)
	return []*site{
		{Name: "classic", About: "hard 404s, real directories, leaked files, test copy", Port: 8901, Truth: classicTruth,
			Neutral: []string{"/"}, Security: []string{"sensitive-file", "dir-listing", "exposed-copy", "insecure-form"}, handler: classicHandler()},
		{Name: "soft-404", About: "every unknown path is a 200 page that changes size every time", Port: 8902, Truth: shopTruth,
			Neutral: []string{"/"}, handler: shopHandler()},
		{Name: "spa", About: "single-page app: catch-all shell, endpoints only in JS/robots/sitemap/headers", Port: 8903, Truth: spaTruth,
			Neutral: []string{"/", "/static/", "/robots.txt", "/sitemap.xml", "/settings/billing"}, handler: spaHandler()},
		{Name: "rate-limited", About: "classic site behind a 40 req/s limit answering 429", Port: 8904, Truth: classicTruth,
			Neutral: []string{"/"}, handler: limited, reset: resetLimiter},
		{Name: "api-params", About: "parameter fuzzing: /api/user?id=FUZZ, misses are 200 JSON errors with a random id and timestamp", Port: 8905,
			Truth:    map[string]string{"id=7": "param", "id=42": "param", "id=1337": "param", "id=4096": "param"},
			FuzzPath: "/api/user?id=FUZZ", Words: ids(5000), handler: apiHandler()},
		{Name: "api-multi", About: "two-wordlist fuzzing: /api/access?u=FUZZ&r=FUZZ2, only specific pairs are valid (clusterbomb)", Port: 8906,
			Truth:    map[string]string{"u=admin&r=root": "param", "u=bob&r=user": "param", "u=carol&r=admin": "param"},
			FuzzPath: "/api/access?u=FUZZ&r=FUZZ2", FuzzPathFFUF: "/api/access?u=W1&r=W2",
			Words: userWords(), Words2: roleWords(), Mode: "clusterbomb", handler: multiHandler()},
		{Name: "spa-deep", About: "bundled SPA: lazy chunks, an exposed source map, API calls built at run time or fired on route change, GraphQL, a WebSocket, writes a scanner must not send", Port: 8907,
			Truth: testsites.SpaDeepTruth, Neutral: testsites.SpaDeepNeutral, Security: []string{"source-map"},
			Args:    map[string][]string{"hellhound": {"-render"}, "katana": {"-hl", "-nos"}},
			handler: spaDeep,
			reset:   func() { spaBase = spa.Writes() },
			Note: func() string {
				return fmt.Sprintf("%d write request(s) (POST, GraphQL mutation) reached the server", spa.Writes()-spaBase)
			}},
		{Name: "auth-app", About: "app behind a login: every path redirects to /login without a session; sliding session cookie renewed as it is used; /logout linked from the home page", Port: 8908,
			Truth: testsites.AuthAppTruth, Neutral: testsites.AuthAppNeutral,
			Setup: func(work string) {
				os.WriteFile(filepath.Join(work, "auth-app.conf"), []byte("[bench]\ncookie = sid="+testsites.AuthStartCookie+"\ncheck = /account\n"), 0o600)
			},
			Args: map[string][]string{
				"hellhound": {"-auth-profile", "{work}/auth-app.conf", "-session"},
				"ffuf":      {"-H", "Cookie: sid=" + testsites.AuthStartCookie},
				"katana":    {"-H", "Cookie: sid=" + testsites.AuthStartCookie},
			},
			handler: app, reset: app.Reset,
			Note: func() string { return fmt.Sprintf("%d session(s) ended by requesting /logout", app.Logouts()) }},
	}
}
