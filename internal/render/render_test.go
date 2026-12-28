package render

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLaunchArgsConfineTheBrowser(t *testing.T) {
	c := &Chrome{Proxy: "http://127.0.0.1:8080", Insecure: true, UserAgent: "ua"}
	a := strings.Join(c.launchArgs([]string{"app.example.com", "*.example.com"}), " ")
	for _, want := range []string{"--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE app.example.com, EXCLUDE *.example.com",
		"--proxy-server=http://127.0.0.1:8080", "--ignore-certificate-errors", "--user-agent=ua", "--block-new-web-contents"} {
		if !strings.Contains(a, want) {
			t.Errorf("launch args lack %q:\n%s", want, a)
		}
	}
	re := hostPattern([]string{"app.example.com", "*.corp.test"})
	for h, want := range map[string]bool{"app.example.com": true, "a.b.corp.test": true, "corp.test": false, "evil.com": false, "app.example.com.evil.com": false} {
		if re.MatchString(h) != want {
			t.Errorf("host %s allowed=%v, want %v", h, !want, want)
		}
	}
}

func TestGraphQLOp(t *testing.T) {
	for body, want := range map[string]string{
		`{"query":"query Me { me { id } }"}`:                     "query",
		`{"query":"{ products { id } }"}`:                        "query",
		`{"query":"mutation Del { deleteUser(id:1) }"}`:          "mutation",
		`[{"query":"query A{a}"},{"query":"mutation B{b}"}]`:     "mutation",
		`{"query":"subscription S { ticks }"}`:                   "subscription",
		`{"email":"x"}`:                                          "",
		`{"query":"  fragment F on User{id} query Q{me{...F}}"}`: "mutation", // unrecognised: treated as a write
	} {
		if got := graphQLOp("http://t/graphql", body); got != want {
			t.Errorf("graphQLOp(%s) = %q, want %q", body, got, want)
		}
	}
	if got := graphQLOp("http://t/graphql?query=%7Bme%7Bid%7D%7D", ""); got != "query" {
		t.Errorf("GET ?query= = %q", got)
	}
}

func TestRouteSafety(t *testing.T) {
	for _, r := range []string{"http://t/logout", "http://t/account/sign-out", "http://t/users/7/delete", "http://t/#/signout"} {
		if !unsafeRoute.MatchString(r) {
			t.Errorf("%s must not be visited", r)
		}
	}
	if unsafeRoute.MatchString("http://t/settings") || !looksLikeFile("http://t/a/report.pdf") || looksLikeFile("http://t/about") {
		t.Error("route filters")
	}
}

func browser(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("-short")
	}
	path, err := Find("")
	if err != nil || os.Geteuid() == 0 {
		t.Skip("no usable local browser")
	}
	return path
}

// The app the browser renders: what it does only exists at runtime.
const appPage = `<!doctype html><html><body><div id="v"></div>
<nav><a href="/settings">Settings</a> <a href="#/reports">Reports</a> <a href="/logout">Log out</a> <a href="/files/terms.pdf">Terms</a></nav>
<script>
var api = ["", "api", "v2", "profile"].join("/");          // never written out whole
fetch(api).then(function(r){return r.json()});
var x = new XMLHttpRequest(); x.open("GET", "/api/v2/flags?env=prod"); x.send();
fetch("/api/track", {method: "POST", body: "{}"});           // a write: must be blocked
fetch("/graphql", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({query: "query Me { me { id } }"})});
fetch("/graphql", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({query: "mutation Drop { dropAll }"})});
fetch("http://evil.example/steal");                          // another host: must never be reached
try { new WebSocket("ws://" + location.host + "/ws/live"); } catch (e) {}
function route() {
  var p = location.pathname, h = location.hash;
  if (p === "/settings") fetch("/api/v2/settings/" + "config");
  if (p === "/logout") fetch("/api/session/end");            // must never run
  if (h === "#/reports") fetch("/api/v2/reports?" + "month=12");
}
window.addEventListener("popstate", route);
window.addEventListener("hashchange", route);
alert("dialogs do not block rendering");
</script></body></html>`

func TestRenderCapturesBackgroundRequestsReadOnly(t *testing.T) {
	path := browser(t)
	var mu sync.Mutex
	got := map[string]int{}
	var auth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		key := r.Method + " " + r.URL.Path
		if strings.Contains(string(body), "mutation") {
			key += " mutation"
		}
		got[key]++
		auth = append(auth, r.Header.Get("Authorization"))
		mu.Unlock()
		switch {
		case r.URL.Path == "/" || r.URL.Path == "/settings":
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, appPage)
		case strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/graphql":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"ok":true}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := &Chrome{Path: path, Timeout: 40 * time.Second, Settle: 3 * time.Second, Headers: map[string]string{"Authorization": "Bearer test-token"}}
	defer c.Close()
	res, err := c.Render(context.Background(), srv.URL+"/")
	if err != nil {
		t.Skipf("browser could not run here: %v", err)
	}
	seen := map[string]Request{}
	for _, r := range res.Requests {
		seen[r.Method+" "+strings.TrimPrefix(r.URL, srv.URL)] = r
	}
	for _, want := range []string{"GET /api/v2/profile", "GET /api/v2/flags?env=prod", "POST /graphql", "GET /api/v2/settings/config", "GET /api/v2/reports?month=12"} {
		if _, ok := seen[want]; !ok {
			t.Errorf("request %q not captured; got %v", want, keys(seen))
		}
	}
	if r := seen["GET /api/v2/flags?env=prod"]; r.Type != "XHR" || r.Status != 200 {
		t.Errorf("XHR recorded as %+v", r)
	}
	if r := seen["POST /api/track"]; !r.Blocked {
		t.Errorf("the POST write must be recorded as blocked: %+v", r)
	}
	if r, ok := seen["GET ws://"+strings.TrimPrefix(srv.URL, "http://")+"/ws/live"]; !ok || r.Type != "WebSocket" {
		t.Errorf("WebSocket not captured: %v", keys(seen))
	}
	if r, ok := seen["GET http://evil.example/steal"]; !ok || !r.Blocked {
		t.Errorf("the off-host request must be blocked: %+v %v", r, ok)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, never := range []string{"POST /api/track", "POST /graphql mutation", "GET /api/session/end", "GET /logout"} {
		if got[never] > 0 {
			t.Errorf("%q reached the server: rendering must be read-only", never)
		}
	}
	if got["POST /graphql"] != 1 {
		t.Errorf("the GraphQL query should go through once, got %d", got["POST /graphql"])
	}
	for _, a := range auth {
		if a != "Bearer test-token" {
			t.Errorf("a browser request lacked the auth header: %q", a)
			break
		}
	}
	if !strings.Contains(strings.Join(res.Routes, " "), "/settings") {
		t.Errorf("routes visited: %v", res.Routes)
	}
	if !strings.Contains(string(res.DOM), `href="/settings"`) {
		t.Error("DOM missing")
	}
}

func keys(m map[string]Request) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestRenderHonoursTimeoutAndReusesOneBrowser(t *testing.T) {
	path := browser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hang" {
			<-r.Context().Done()
			return
		}
		io.WriteString(w, "<html><body>ok</body></html>")
	}))
	defer srv.Close()
	c := &Chrome{Path: path, Timeout: 3 * time.Second, Settle: time.Second}
	defer c.Close()
	start := time.Now()
	if _, err := c.Render(context.Background(), srv.URL+"/hang"); err == nil {
		t.Error("expected an error for a page that never loads")
	}
	if d := time.Since(start); d > 12*time.Second {
		t.Errorf("returned after %v; the 3s limit was not enforced", d)
	}
	pid := c.browser.Pid()
	for i := 0; i < 3; i++ {
		if _, err := c.Render(context.Background(), srv.URL+"/"); err != nil {
			t.Fatal(err)
		}
	}
	if c.browser.Pid() != pid {
		t.Error("each page should reuse the one browser")
	}
}
