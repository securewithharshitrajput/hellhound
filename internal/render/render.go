// Package render loads pages in a local headless Chrome/Chromium through
// the DevTools protocol (internal/cdp) and reports what their JavaScript
// did: the DOM it built, the links in it, and every request the page made
// in the background — XHR, fetch, WebSocket, EventSource, GraphQL —
// during load and during safe client-side route changes.
//
// Rendering is read-only. Every request the page makes is intercepted:
// GET, HEAD and OPTIONS go through, a GraphQL query (not a mutation) goes
// through, and anything else (a POST, PUT, DELETE the page's scripts send
// on load) is recorded as an endpoint and blocked, so rendering a page can
// never change data on the target. Nothing is clicked and no form is
// submitted: routes are visited the way the app's own router would, by
// changing the history state. The browser can only reach the target's own
// hosts: every other name resolves nowhere, and requests to other hosts
// are blocked a second time at interception.
//
// No browser is bundled or downloaded and no Go dependency is added.
package render

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/securewithharshitrajput/hellhound/internal/cdp"
)

// candidates are the executable names tried, in order, when no path is given.
var candidates = []string{
	"google-chrome", "google-chrome-stable", "chromium", "chromium-browser",
	"chrome", "microsoft-edge", "brave-browser",
}

// Find returns the path of a usable browser binary. explicit, when set,
// must exist; otherwise PATH and a few well-known locations are searched.
func Find(explicit string) (string, error) {
	if explicit != "" {
		if p, err := exec.LookPath(explicit); err == nil {
			return p, nil
		}
		return "", fmt.Errorf("browser %q not found", explicit)
	}
	for _, name := range candidates {
		if p, err := exec.LookPath(name); err == nil {
			return p, nil
		}
	}
	for _, p := range []string{
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/Applications/Chromium.app/Contents/MacOS/Chromium",
		`C:\Program Files\Google\Chrome\Application\chrome.exe`,
		`C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`,
	} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", errors.New("no Chrome/Chromium found (install one, or pass its path with -render-browser)")
}

// Request is one request a rendered page made.
type Request struct {
	URL     string `json:"url"`
	Method  string `json:"method"`
	Type    string `json:"type"`              // XHR, Fetch, WebSocket, EventSource, Script, Document, ...
	Status  int    `json:"status,omitempty"`  // 0: no answer (blocked, failed, or a WebSocket)
	MIME    string `json:"mime,omitempty"`    // response content type
	Blocked bool   `json:"blocked,omitempty"` // not let through: a write, or another host
	GraphQL string `json:"graphql,omitempty"` // "query", "mutation" or "subscription" for GraphQL calls
	Route   string `json:"route,omitempty"`   // the page URL (route) that made it
}

// Result is what rendering one page found.
type Result struct {
	DOM      []byte    // the document after its scripts ran
	Links    []string  // link targets in the DOM, after every route visited
	Requests []Request // background requests, in order
	Routes   []string  // client-side routes visited
}

// Chrome renders pages in one local headless browser, started on first
// use and shared by every page (each page gets its own tab).
type Chrome struct {
	Path      string        // browser binary
	Timeout   time.Duration // hard limit per page (0: 30s)
	Settle    time.Duration // how long a page's network may stay busy after load (0: 4s)
	Proxy     string        // optional proxy URL
	Insecure  bool          // accept invalid TLS certificates
	UserAgent string
	MaxBytes  int64             // cap on the DOM read back (0: 4 MiB)
	Headers   map[string]string // sent with every request (e.g. Authorization, Cookie)
	// Hosts are the names the browser may reach; "*.example.com" covers
	// subdomains. Empty: the host of the first page rendered.
	Hosts []string
	// MaxRoutes bounds the client-side routes visited per page (0: 12; -1: none).
	MaxRoutes int

	mu       sync.Mutex
	browser  *cdp.Browser
	startErr error
	hostRE   *regexp.Regexp
}

// maxDOM is the default cap on a rendered DOM.
const maxDOM = 4 << 20

// maxRequestsPerPage bounds what one page can report.
const maxRequestsPerPage = 2000

// launchArgs are the browser flags: confined to the allowed hosts.
func (c *Chrome) launchArgs(hosts []string) []string {
	rules := []string{"MAP * ~NOTFOUND"}
	for _, h := range hosts {
		rules = append(rules, "EXCLUDE "+h)
	}
	a := []string{
		"--host-resolver-rules=" + strings.Join(rules, ", "),
		"--block-new-web-contents", "--incognito",
	}
	if c.UserAgent != "" {
		a = append(a, "--user-agent="+c.UserAgent)
	}
	if c.Proxy != "" {
		a = append(a, "--proxy-server="+c.Proxy)
	}
	if c.Insecure {
		a = append(a, "--ignore-certificate-errors")
	}
	return a
}

// hostPattern turns Hosts into one matcher.
func hostPattern(hosts []string) *regexp.Regexp {
	var alts []string
	for _, h := range hosts {
		h = strings.ToLower(h)
		if rest, ok := strings.CutPrefix(h, "*."); ok {
			alts = append(alts, `(?:[a-z0-9-]+\.)+`+regexp.QuoteMeta(rest))
		} else {
			alts = append(alts, regexp.QuoteMeta(h))
		}
	}
	return regexp.MustCompile(`^(?:` + strings.Join(alts, "|") + `)$`)
}

func (c *Chrome) start(ctx context.Context, pageHost string) (*cdp.Browser, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.browser != nil || c.startErr != nil {
		return c.browser, c.startErr
	}
	if os.Geteuid() == 0 {
		c.startErr = errors.New("refusing to start a browser as root (Chrome's sandbox cannot run as root, and rendering untrusted pages without it is unsafe) — run hellhound as a normal user to use -render")
		return nil, c.startErr
	}
	hosts := c.Hosts
	if len(hosts) == 0 {
		hosts = []string{pageHost}
	}
	c.hostRE = hostPattern(hosts)
	// The browser outlives this page: it is stopped by Close, not by ctx.
	b, err := cdp.Launch(context.Background(), cdp.LaunchOptions{Path: c.Path, Args: c.launchArgs(hosts)})
	if err != nil {
		c.startErr = err
		return nil, err
	}
	sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	b.Call(sctx, "", "Browser.setDownloadBehavior", map[string]any{"behavior": "deny"}, nil)
	c.browser = b
	return b, nil
}

// Close stops the browser (every process it started).
func (c *Chrome) Close() {
	c.mu.Lock()
	b := c.browser
	c.browser = nil
	c.mu.Unlock()
	if b != nil {
		b.Close()
	}
}

// Describe returns a one-line description for logs.
func (c *Chrome) Describe() string { return strings.TrimSpace(c.Path) }

// DOM is Render, returning only the document (the earlier API).
func (c *Chrome) DOM(ctx context.Context, rawURL string) ([]byte, error) {
	r, err := c.Render(ctx, rawURL)
	return r.DOM, err
}

// unsafeRoute matches routes never visited: leaving them alone keeps a
// session alive and keeps rendering read-only even for an app that acts
// on navigation.
var unsafeRoute = regexp.MustCompile(`(?i)(log-?out|log-?off|sign-?out|sign_out|/exit\b|delete|remove|destroy|unsubscribe|deactivate|revoke|reset)`)

// Render loads rawURL in a new tab, lets its scripts and background
// requests settle, visits up to MaxRoutes client-side routes found in it,
// and returns what it saw.
func (c *Chrome) Render(ctx context.Context, rawURL string) (Result, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return Result{}, fmt.Errorf("cannot render %q", rawURL)
	}
	b, err := c.start(ctx, u.Hostname())
	if err != nil {
		return Result{}, err
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	p, err := b.NewPage(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("rendering %s: %w", rawURL, err)
	}
	defer p.Close()
	s := newSession(c, p, rawURL)
	defer s.stop()
	return s.run(ctx, rawURL)
}

// session is the state of one page while it renders.
type session struct {
	c      *Chrome
	p      *cdp.Page
	events chan cdp.Event
	unsub  func()
	quit   chan struct{}

	mu       sync.Mutex
	reqs     []Request
	byID     map[string]int // network requestId -> index in reqs
	inflight map[string]bool
	lastNet  time.Time
	loaded   chan struct{}
	route    string
}

func newSession(c *Chrome, p *cdp.Page, start string) *session {
	s := &session{c: c, p: p, events: make(chan cdp.Event, 4096), quit: make(chan struct{}),
		byID: map[string]int{}, inflight: map[string]bool{}, loaded: make(chan struct{}, 1), route: start, lastNet: time.Now()}
	s.unsub = p.Subscribe(func(e cdp.Event) {
		select {
		case s.events <- e:
		default: // never block the connection; a flood loses events, not the scan
		}
	})
	return s
}

func (s *session) stop() {
	s.unsub()
	close(s.quit)
}

func (s *session) run(ctx context.Context, rawURL string) (Result, error) {
	go s.loop(ctx)
	call := func(method string, params any) error { return s.p.Call(ctx, method, params, nil) }
	if err := call("Fetch.enable", map[string]any{"patterns": []map[string]string{{"urlPattern": "*", "requestStage": "Request"}}}); err != nil {
		return Result{}, err
	}
	for _, m := range []string{"Network.enable", "Page.enable"} {
		if err := call(m, nil); err != nil {
			return Result{}, err
		}
	}
	if len(s.c.Headers) > 0 {
		if err := call("Network.setExtraHTTPHeaders", map[string]any{"headers": s.c.Headers}); err != nil {
			return Result{}, err
		}
	}
	var nav struct {
		ErrorText string `json:"errorText"`
	}
	if err := s.p.Call(ctx, "Page.navigate", map[string]string{"url": rawURL}, &nav); err != nil {
		return Result{}, fmt.Errorf("rendering %s: %w", rawURL, err)
	}
	if nav.ErrorText != "" {
		return Result{}, fmt.Errorf("rendering %s: %s", rawURL, nav.ErrorText)
	}
	select {
	case <-s.loaded:
	case <-ctx.Done():
		return Result{}, fmt.Errorf("rendering %s: %w", rawURL, ctx.Err())
	}
	settle := s.c.Settle
	if settle <= 0 {
		settle = 4 * time.Second
	}
	s.waitIdle(ctx, settle)

	res := Result{}
	res.DOM, _ = s.evalString(ctx, "document.documentElement ? document.documentElement.outerHTML : ''")
	if max := s.maxDOM(); int64(len(res.DOM)) > max {
		res.DOM = res.DOM[:max]
	}
	links := map[string]bool{}
	addLinks := func() {
		for _, l := range s.anchors(ctx) {
			links[l] = true
		}
	}
	addLinks()

	maxRoutes := s.c.MaxRoutes
	if maxRoutes == 0 {
		maxRoutes = 12
	}
	visited := map[string]bool{rawURL: true}
	for queue := sortedKeys(links); maxRoutes > 0 && len(queue) > 0 && ctx.Err() == nil; {
		r := queue[0]
		queue = queue[1:]
		if visited[r] || !s.sameOrigin(rawURL, r) || unsafeRoute.MatchString(r) || looksLikeFile(r) {
			continue
		}
		visited[r] = true
		s.mu.Lock()
		s.route = r
		s.mu.Unlock()
		if how, _ := s.evalString(ctx, routeJS(r)); string(how) == "skip" {
			continue
		}
		res.Routes = append(res.Routes, r)
		maxRoutes--
		s.waitIdle(ctx, 2*time.Second)
		before := len(links)
		addLinks()
		if len(links) > before { // the route rendered new links: visit them too
			queue = append(queue, newKeys(links, visited)...)
		}
	}
	res.Links = sortedKeys(links)
	res.Requests = s.requests()
	return res, nil
}

func (s *session) maxDOM() int64 {
	if s.c.MaxBytes > 0 {
		return s.c.MaxBytes
	}
	return maxDOM
}

// loop handles the page's events: it answers every intercepted request
// (continue or block) and keeps the request log.
func (s *session) loop(ctx context.Context) {
	for {
		select {
		case <-s.quit:
			return
		case <-ctx.Done():
			return
		case e := <-s.events:
			s.handle(ctx, e)
		}
	}
}

func (s *session) handle(ctx context.Context, e cdp.Event) {
	switch e.Method {
	case "Page.loadEventFired":
		select {
		case s.loaded <- struct{}{}:
		default:
		}
	case "Page.javascriptDialogOpening": // alert()/confirm() would block the page
		go s.p.Call(ctx, "Page.handleJavaScriptDialog", map[string]any{"accept": false}, nil)
	case "Fetch.requestPaused":
		var ev struct {
			RequestID string `json:"requestId"`
			// NetworkID is the same request's id in the Network domain: it
			// ties this decision to that request's other events.
			NetworkID string `json:"networkId"`
			Request   struct {
				URL      string `json:"url"`
				Method   string `json:"method"`
				PostData string `json:"postData"`
			} `json:"request"`
			ResourceType string `json:"resourceType"`
		}
		if json.Unmarshal(e.Params, &ev) != nil {
			return
		}
		allow, gql := s.allowed(ev.Request.URL, ev.Request.Method, ev.Request.PostData)
		if !allow {
			s.record(Request{URL: ev.Request.URL, Method: ev.Request.Method, Type: ev.ResourceType, Blocked: true, GraphQL: gql}, ev.NetworkID, false)
			go s.p.Call(ctx, "Fetch.failRequest", map[string]any{"requestId": ev.RequestID, "errorReason": "BlockedByClient"}, nil)
			return
		}
		if gql != "" {
			s.record(Request{URL: ev.Request.URL, Method: ev.Request.Method, Type: ev.ResourceType, GraphQL: gql}, ev.NetworkID, false)
		}
		go s.p.Call(ctx, "Fetch.continueRequest", map[string]any{"requestId": ev.RequestID}, nil)
	case "Network.requestWillBeSent":
		var ev struct {
			RequestID string `json:"requestId"`
			Request   struct {
				URL      string `json:"url"`
				Method   string `json:"method"`
				PostData string `json:"postData"`
			} `json:"request"`
			Type string `json:"type"`
		}
		if json.Unmarshal(e.Params, &ev) != nil || strings.HasPrefix(ev.Request.URL, "data:") {
			return
		}
		_, gql := s.allowed(ev.Request.URL, ev.Request.Method, ev.Request.PostData)
		s.record(Request{URL: ev.Request.URL, Method: ev.Request.Method, Type: ev.Type, GraphQL: gql}, ev.RequestID, true)
	case "Network.webSocketCreated":
		var ev struct {
			RequestID string `json:"requestId"`
			URL       string `json:"url"`
		}
		if json.Unmarshal(e.Params, &ev) == nil {
			s.record(Request{URL: ev.URL, Method: "GET", Type: "WebSocket"}, "", false)
		}
	case "Network.responseReceived":
		var ev struct {
			RequestID string `json:"requestId"`
			Response  struct {
				Status   int    `json:"status"`
				MimeType string `json:"mimeType"`
			} `json:"response"`
		}
		if json.Unmarshal(e.Params, &ev) == nil {
			s.mu.Lock()
			if i, ok := s.byID[ev.RequestID]; ok {
				s.reqs[i].Status, s.reqs[i].MIME = ev.Response.Status, ev.Response.MimeType
			}
			s.mu.Unlock()
		}
	case "Network.loadingFinished", "Network.loadingFailed":
		var ev struct {
			RequestID string `json:"requestId"`
		}
		if json.Unmarshal(e.Params, &ev) == nil {
			s.mu.Lock()
			delete(s.inflight, ev.RequestID)
			s.lastNet = time.Now()
			s.mu.Unlock()
		}
	}
}

// record logs a request. The events of one request (sent, intercepted,
// answered) share Chrome's request id and are merged by it; different
// requests are listed once per method, URL, GraphQL operation type and
// blocked state. inflight marks a request the page is now waiting for.
func (s *session) record(r Request, requestID string, inflight bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastNet = time.Now()
	if requestID != "" && inflight {
		s.inflight[requestID] = true
	}
	r.Route = s.route
	if u, err := url.Parse(r.URL); err == nil && u.Hostname() != "" && s.c.hostRE != nil && !s.c.hostRE.MatchString(strings.ToLower(u.Hostname())) {
		r.Blocked = true // another host: it resolves nowhere, so it never leaves
	}
	if requestID != "" {
		if i, ok := s.byID[requestID]; ok {
			s.merge(i, r)
			return
		}
	}
	if len(s.reqs) >= maxRequestsPerPage {
		return
	}
	s.reqs = append(s.reqs, r)
	if requestID != "" {
		s.byID[requestID] = len(s.reqs) - 1
	}
}

// merge folds another event of the same request into its entry.
func (s *session) merge(i int, r Request) {
	q := &s.reqs[i]
	if q.GraphQL == "" || r.GraphQL == "mutation" || r.GraphQL == "subscription" {
		if r.GraphQL != "" {
			q.GraphQL = r.GraphQL
		}
	}
	q.Blocked = q.Blocked || r.Blocked // a blocked request stays blocked
	if q.Type == "" || q.Type == "Other" {
		q.Type = r.Type
	}
}

// requests lists the page's requests, one per method, URL, operation type
// and blocked state.
func (s *session) requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	type key struct {
		url, method, gql string
		blocked          bool
	}
	seen := map[key]int{}
	var out []Request
	for _, q := range s.reqs {
		k := key{q.URL, q.Method, q.GraphQL, q.Blocked}
		if i, ok := seen[k]; ok {
			if out[i].Status == 0 {
				out[i].Status = q.Status
			}
			continue
		}
		seen[k] = len(out)
		out = append(out, q)
	}
	return out
}

// allowed decides whether an intercepted request may go out, and names
// its GraphQL operation type if it is one.
func (s *session) allowed(rawURL, method, body string) (bool, string) {
	gql := graphQLOp(rawURL, body)
	u, err := url.Parse(rawURL)
	if err != nil {
		return false, gql
	}
	switch u.Scheme {
	case "http", "https", "ws", "wss":
		if s.c.hostRE != nil && !s.c.hostRE.MatchString(strings.ToLower(u.Hostname())) {
			return false, gql
		}
	case "data", "blob", "about":
		return true, ""
	default:
		return false, gql
	}
	switch strings.ToUpper(method) {
	case "GET", "HEAD", "OPTIONS":
		return true, gql
	case "POST":
		if gql == "query" {
			return true, gql // a GraphQL read sent the way GraphQL clients send it
		}
	}
	return false, gql
}

var gqlOpRe = regexp.MustCompile(`^\s*(query|mutation|subscription)\b`)

// graphQLOp recognises a GraphQL operation in a JSON body (or a ?query=
// URL) and returns its type: "query" for a read (including the
// "{ field }" shorthand), "mutation" or "subscription"; "" otherwise.
// A batch counts as a mutation if any operation in it is one.
func graphQLOp(rawURL, body string) string {
	var docs []string
	if body != "" {
		var one struct {
			Query *string `json:"query"`
		}
		var many []struct {
			Query *string `json:"query"`
		}
		switch {
		case json.Unmarshal([]byte(body), &one) == nil && one.Query != nil:
			docs = append(docs, *one.Query)
		case json.Unmarshal([]byte(body), &many) == nil && len(many) > 0:
			for _, m := range many {
				if m.Query != nil {
					docs = append(docs, *m.Query)
				}
			}
		}
	} else if u, err := url.Parse(rawURL); err == nil && u.Query().Get("query") != "" {
		docs = append(docs, u.Query().Get("query"))
	}
	if len(docs) == 0 {
		return ""
	}
	op := "query"
	for _, d := range docs {
		if m := gqlOpRe.FindStringSubmatch(d); m != nil && m[1] != "query" {
			op = m[1]
			if op == "mutation" {
				return op
			}
		} else if m == nil && !strings.HasPrefix(strings.TrimSpace(d), "{") {
			return "mutation" // not recognisable as a read: treat as a write
		}
	}
	return op
}

// waitIdle waits until no request has been in flight for 500ms, or max.
func (s *session) waitIdle(ctx context.Context, max time.Duration) {
	deadline := time.Now().Add(max)
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for time.Now().Before(deadline) {
		s.mu.Lock()
		quiet := len(s.inflight) == 0 && time.Since(s.lastNet) >= 500*time.Millisecond
		s.mu.Unlock()
		if quiet {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *session) evalString(ctx context.Context, expr string) ([]byte, error) {
	var ev struct {
		Result struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
	}
	if err := s.p.Call(ctx, "Runtime.evaluate", map[string]any{"expression": expr, "returnByValue": true}, &ev); err != nil {
		return nil, err
	}
	var str string
	if json.Unmarshal(ev.Result.Value, &str) == nil {
		return []byte(str), nil
	}
	return ev.Result.Value, nil
}

// anchors lists the absolute link targets in the current DOM.
func (s *session) anchors(ctx context.Context) []string {
	raw, err := s.evalString(ctx, `JSON.stringify(Array.from(document.querySelectorAll("a[href],[routerlink],[data-href]")).slice(0,2000).map(function(a){return a.href||new URL(a.getAttribute("routerlink")||a.getAttribute("data-href"),location.href).href}))`)
	if err != nil {
		return nil
	}
	var out []string
	json.Unmarshal(raw, &out)
	return out
}

// routeJS changes the page's route the way its router would — a hash
// change, or pushState plus a popstate event — without a page load and
// without clicking anything.
func routeJS(target string) string {
	q, _ := json.Marshal(target)
	return `(function(u){try{var t=new URL(u,location.href);if(t.origin!==location.origin)return "skip";` +
		`if(t.pathname===location.pathname&&t.search===location.search){if(t.hash===location.hash)return "skip";location.hash=t.hash;return "hash"}` +
		`history.pushState(null,"",t.pathname+t.search+t.hash);window.dispatchEvent(new PopStateEvent("popstate",{state:null}));return "push"}catch(e){return "skip"}})(` + string(q) + `)`
}

func (s *session) sameOrigin(a, b string) bool {
	ua, err1 := url.Parse(a)
	ub, err2 := url.Parse(b)
	return err1 == nil && err2 == nil && ua.Scheme == ub.Scheme && ua.Host == ub.Host
}

// looksLikeFile: links to downloads and assets are not routes.
func looksLikeFile(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return true
	}
	p := strings.ToLower(u.Path)
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		p = p[i:]
	}
	return strings.Contains(p, ".") && !strings.HasSuffix(p, ".html") && !strings.HasSuffix(p, ".htm")
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func newKeys(m, seen map[string]bool) []string {
	var out []string
	for k := range m {
		if !seen[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}
