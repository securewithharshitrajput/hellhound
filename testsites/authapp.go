package testsites

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
)

// AuthApp is a web application behind a login, with the session problems
// an authenticated scan runs into:
//
//   - every page needs a session (a cookie "sid", or "Authorization:
//     Bearer <token>"); without one, every path — real or not — redirects
//     to /login?next=<path>, so an unauthenticated scan sees only
//     redirects that differ for each path;
//   - a sliding session: once a token has served RenewEvery requests,
//     every answer to it carries a successor (Set-Cookie), and a token
//     expires after TokenUses requests — a client with a cookie jar stays
//     logged in, a fixed Cookie header does not;
//   - /logout ends the session that requests it, and the home page links
//     to it;
//   - ExpireAfter, when set, ends the starting session for good after
//     that many requests (a session revoked mid-scan); a fresh session is
//     issued by GET /__reissue (loopback only).
type AuthApp struct {
	// TokenUses is how many requests a token serves before it expires
	// unless renewed (0 = no limit).
	TokenUses int
	// RenewEvery: after this many uses of a token, the answer sets a new
	// one (0 = never renew).
	RenewEvery int
	// ExpireAfter ends the starting session after this many requests
	// (0 = never).
	ExpireAfter int

	mu      sync.Mutex
	tokens  map[string]*authTok
	seq     int
	logouts int
}

type authTok struct {
	uses     int
	next     string // the successor, once renewed
	dead     bool
	starting bool
}

// AuthStartCookie and AuthStartBearer are the starting session's
// credentials (the same session, as a cookie or a bearer token).
const (
	AuthStartCookie = "start-7f3a9e"
	AuthStartBearer = "start-7f3a9e"
)

// AuthAppTruth: the pages behind the login.
var AuthAppTruth = map[string]string{
	"/account":     "fuzz",
	"/admin":       "fuzz",
	"/admin/users": "fuzz",
	"/api":         "fuzz",
	"/api/keys":    "fuzz",
	"/billing":     "fuzz",
	"/dashboard":   "fuzz",
	"/export":      "fuzz",
	"/reports":     "fuzz",
	"/settings":    "fuzz",
	"/members":     "crawl", // linked from /dashboard only
}

// AuthAppNeutral are public or session-control pages.
var AuthAppNeutral = []string{"/", "/login", "/logout", "/static/", "/robots.txt"}

// NewAuthApp returns an auth-app with a fresh session store.
func NewAuthApp(tokenUses, renewEvery, expireAfter int) *AuthApp {
	a := &AuthApp{TokenUses: tokenUses, RenewEvery: renewEvery, ExpireAfter: expireAfter}
	a.Reset()
	return a
}

// Reset forgets every session but the starting one (between bench runs).
func (a *AuthApp) Reset() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.tokens = map[string]*authTok{AuthStartCookie: {starting: true}}
	a.seq, a.logouts = 0, 0
}

// Logouts counts sessions ended by a request to /logout.
func (a *AuthApp) Logouts() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.logouts
}

// session checks the request's credentials, counts the use, and returns
// a renewed token to set (or "").
func (a *AuthApp) session(r *http.Request) (ok bool, renew, token string) {
	if c, err := r.Cookie("sid"); err == nil {
		token = c.Value
	} else if b, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); found {
		token = b
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	t := a.tokens[token]
	if t == nil || t.dead {
		return false, "", token
	}
	t.uses++
	if t.starting && a.ExpireAfter > 0 && t.uses > a.ExpireAfter {
		t.dead = true
		return false, "", token
	}
	if a.TokenUses > 0 && t.uses > a.TokenUses {
		t.dead = true
		return false, "", token
	}
	if a.RenewEvery > 0 && t.uses >= a.RenewEvery {
		// Like most sliding sessions: every answer to the old token carries
		// its successor until the client switches.
		if t.next == "" {
			t.next = a.mint("s")
		}
		renew = t.next
	}
	return true, renew, token
}

func (a *AuthApp) mint(prefix string) string {
	a.seq++
	tok := fmt.Sprintf("%s-%06d", prefix, a.seq)
	a.tokens[tok] = &authTok{}
	return tok
}

func authPage(w http.ResponseWriter, code int, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	fmt.Fprintf(w, "<!doctype html><html><head><title>%s — Ledgerly</title><link rel=stylesheet href=/static/app.css></head><body><h1>%s</h1>%s</body></html>", title, title, body)
}

var authPages = map[string][2]string{
	"/account":     {"Your account", `<p>Signed in as dana@ledgerly.test.</p><a href="/settings">Settings</a>`},
	"/admin/":      {"Administration", `<a href="/admin/users">Users</a>`},
	"/admin/users": {"Users", `<table><tr><td>dana</td><td>admin</td></tr><tr><td>lee</td><td>viewer</td></tr></table>`},
	"/billing":     {"Billing", `<p>Plan: Business. Next invoice 2027-01-01.</p>`},
	"/dashboard":   {"Dashboard", `<p>3 open reports.</p><a href="/reports">Reports</a> <a href="/members">Team members</a>`},
	"/export":      {"Export", `<form method="get" action="/export"><select name="f"><option>csv</option></select></form>`},
	"/reports":     {"Reports", `<ul><li>Q4 revenue</li><li>Churn</li></ul>`},
	"/settings":    {"Settings", `<p>Two-factor authentication: on.</p>`},
	"/members":     {"Team members", `<ul><li>dana</li><li>lee</li><li>sam</li></ul>`},
}

func (a *AuthApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch p {
	case "/static/app.css":
		w.Header().Set("Content-Type", "text/css")
		io.WriteString(w, "body{font-family:sans-serif}")
		return
	case "/robots.txt":
		io.WriteString(w, "User-agent: *\nDisallow: /admin/\n")
		return
	case "/login":
		authPage(w, 200, "Sign in", `<form method="post" action="/login"><input name="email"><input type="password" name="password"><button>Sign in</button></form>`)
		return
	case "/__reissue":
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			http.NotFound(w, r)
			return
		}
		a.mu.Lock()
		tok := a.mint("renewed")
		a.mu.Unlock()
		io.WriteString(w, tok+"\n")
		return
	}
	ok, renew, token := a.session(r)
	if !ok {
		if p == "/" {
			authPage(w, 200, "Ledgerly", `<p>Bookkeeping for teams.</p><a href="/login">Sign in</a>`)
			return
		}
		http.Redirect(w, r, "/login?next="+p, http.StatusFound)
		return
	}
	if renew != "" {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: renew, Path: "/", HttpOnly: true})
	}
	switch p {
	case "/":
		authPage(w, 200, "Ledgerly", `<p>Welcome back, Dana.</p><a href="/dashboard">Dashboard</a> <a href="/account">Account</a> <a href="/logout">Sign out</a>`)
	case "/logout":
		a.mu.Lock()
		if t := a.tokens[token]; t != nil {
			t.dead = true
		}
		a.logouts++
		a.mu.Unlock()
		http.Redirect(w, r, "/login", http.StatusFound)
	case "/admin", "/api":
		http.Redirect(w, r, p+"/", http.StatusMovedPermanently)
	case "/api/":
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"service":"ledgerly","endpoints":["/api/keys"]}`)
	case "/api/keys":
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"keys":[{"id":"k_live_01","scope":"read"}]}`)
	default:
		if pg, found := authPages[p]; found {
			authPage(w, 200, pg[0], pg[1])
			return
		}
		authPage(w, 404, "Page not found", `<p>There is nothing here.</p>`)
	}
}
