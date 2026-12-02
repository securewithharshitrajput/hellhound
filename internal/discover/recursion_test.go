package discover

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func bigWordlist(n int, extra ...string) []string {
	words := append([]string(nil), extra...)
	for i := 0; i < n; i++ {
		words = append(words, fmt.Sprintf("word%dx", i))
	}
	return words
}

// An ordinary page ("/login": 200, "/login/" 404) must not get a full
// wordlist pass of its own — only the short sample.
func TestPageWithoutChildrenGetsOnlySample(t *testing.T) {
	var under atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/login/") {
			under.Add(1)
		}
		if r.URL.Path == "/login" {
			page(w, 200, "<h1>Sign in</h1><form><input name=email></form>")
			return
		}
		page(w, 404, "<h1>Not Found</h1>")
	}))
	defer srv.Close()
	words := bigWordlist(2000, "login")
	d := New(testEngine(), Options{BaseURL: srv.URL, Wordlist: words, CalibrationN: 6, MaxDepth: 2})
	if _, err := d.Run(context.Background(), "/"); err != nil {
		t.Fatal(err)
	}
	if n := under.Load(); n > int64(len(sampleWords(nil))+20) {
		t.Errorf("sent %d requests under /login/; want only the sample (~%d), not the %d-word list", n, len(sampleWords(nil)), len(words))
	}
}

// Flask-style: "/admin" is a page, "/admin/" a 404, "/admin/users" real.
// The sample finds the child, so the full pass still runs.
func TestFlaskStyleChildStillFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin":
			page(w, 200, "<h1>Admin console</h1><p>staff area with many settings</p>")
		case "/admin/users":
			page(w, 200, "<h1>Users</h1><table><tr><td>alice</td></tr></table>")
		case "/admin/word1500x":
			page(w, 200, "<h1>Deep page only the full list reaches</h1>")
		default:
			page(w, 404, "<h1>Not Found</h1>")
		}
	}))
	defer srv.Close()
	d := New(testEngine(), Options{BaseURL: srv.URL, Wordlist: bigWordlist(2000, "admin", "users"), CalibrationN: 6, MaxDepth: 2})
	res, _ := d.Run(context.Background(), "/")
	got := strings.Join(foundPaths(srv.URL, res), " ")
	for _, want := range []string{"/admin/users", "/admin/word1500x"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s: %s", want, got)
		}
	}
}

func TestCrawlVisitsSitemapAndRobotsSeeds(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			page(w, 200, "home, no links")
		case "/blog/first-post", "/secret-panel":
			page(w, 200, "real "+r.URL.Path)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	res, _ := CrawlOpts(context.Background(), testEngine(), srv.URL, CrawlConfig{MaxDepth: 3, MaxPages: 50,
		Seeds: []string{srv.URL + "/blog/first-post", "/secret-panel", "/private/*.bak", "/missing"}})
	got := map[string]bool{}
	for _, r := range res {
		got[strings.TrimPrefix(r.URL, srv.URL)] = true
	}
	if !got["/blog/first-post"] || !got["/secret-panel"] {
		t.Errorf("seeds not visited: %v", got)
	}
	if len(got) != 2 {
		t.Errorf("want only the two real seeds (404s and wildcard rules dropped), got %v", got)
	}
}

func TestScanDirectoryListingsOpensRedirectedFolders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/backup/":
			page(w, 200, `<h1>Index of /backup</h1><a href="db.sql">db.sql</a>`)
		case "/images/":
			page(w, 200, "<h1>Gallery</h1>")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	results := []Result{
		{URL: srv.URL + "/backup", Status: 301, RedirectTo: "/backup/"},
		{URL: srv.URL + "/images", Status: 301, RedirectTo: srv.URL + "/images/"},
		{URL: srv.URL + "/login", Status: 302, RedirectTo: "/sso"},
	}
	f := ScanDirectoryListings(context.Background(), testEngine(), results)
	if len(f) != 1 || f[0].URL != srv.URL+"/backup/" || f[0].Type != "dir-listing" {
		t.Errorf("got %+v", f)
	}
}

func TestStatusPagesAreFlaggedDespiteBeingHTML(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/server-status":
			page(w, 200, "<h1>Apache Server Status for example.com</h1><p>uptime</p>")
		case "/phpinfo.php":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><head><title>phpinfo()</title></head><body><h1>PHP Version 8.1.2</h1></body></html>")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	got := map[string]bool{}
	for _, f := range ScanSensitive(context.Background(), testEngine(), srv.URL) {
		got[strings.TrimPrefix(f.URL, srv.URL)] = true
	}
	if !got["/server-status"] || !got["/phpinfo.php"] {
		t.Errorf("status pages not flagged: %v", got)
	}
}

// A soft-404 SPA shell served for every path must still be rejected for
// the HTML-based probes.
func TestStatusProbesIgnoreCatchAllShell(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page(w, 200, `<div id="root"></div><script src="/app.js"></script>`)
	}))
	defer srv.Close()
	if f := ScanSensitive(context.Background(), testEngine(), srv.URL); len(f) != 0 {
		t.Errorf("catch-all shell flagged: %+v", f)
	}
}

func TestListingWithBackupsIsHigh(t *testing.T) {
	body := []byte(`<h1>Index of /backup</h1><a href="../">Parent</a> <a href="db-2024.sql">db-2024.sql</a> <a href="site.tar.gz">site.tar.gz</a> <a href="logo.png">logo.png</a> <a href="old/">old/</a> <a href="keepass.kdbx">keepass.kdbx</a> <a href="logs/access.log.2026-12-02">access.log.2026-12-02</a>`)
	f := listingFinding("http://x/backup/", "Index of /backup", body)
	if f.Severity != "high" || f.Evidence != "db-2024.sql, site.tar.gz, keepass.kdbx, access.log.2026-12-02" {
		t.Errorf("got %s %q", f.Severity, f.Evidence)
	}
	plain := listingFinding("http://x/img/", "Index of /img", []byte(`<h1>Index of /img</h1><a href="a.png">a.png</a> <a href="b.jpg">b.jpg</a>`))
	if plain.Severity != "medium" {
		t.Errorf("image-only listing: %s", plain.Severity)
	}
}

// A listing longer than the stored preview is read whole, so risky files
// near the end are not missed.
func TestLongListingReadWhole(t *testing.T) {
	long := strings.Repeat(`<!-- padding to push files past the preview -->`, 300)
	body := `<html><head><title>listing directory /ftp</title></head><body>` + long + `<a href="ftp/package.json.bak">package.json.bak</a></body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	res := []Result{{URL: srv.URL + "/ftp", Status: 200, BodyPreview: previewOf([]byte(body), "text/html")}}
	if f := ClassifyDirListings(res); len(f) != 0 {
		t.Fatalf("cut-off preview should be left to the full fetch, got %+v", f)
	}
	f := ScanDirectoryListings(context.Background(), testEngine(), res)
	if len(f) != 1 || f[0].Severity != "high" || f[0].Evidence != "package.json.bak" {
		t.Errorf("got %+v", f)
	}
}

// A directory with a listing is read from the listing, not guessed: every
// listed entry is found (even names no wordlist has) and no wordlist pass
// runs inside it.
func TestListedDirectoryIsReadNotFuzzed(t *testing.T) {
	var inside atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/backup/") && p != "/backup/" {
			inside.Add(1)
		}
		switch p {
		case "/backup":
			http.Redirect(w, r, "/backup/", http.StatusMovedPermanently)
		case "/backup/":
			page(w, 200, `<h1>Index of /backup</h1><a href="?C=N;O=D">Name</a> <a href="/">Parent Directory</a> <a href="db-2024-xq7.sql">db-2024-xq7.sql</a> <a href="old/">old/</a>`)
		case "/backup/db-2024-xq7.sql":
			fmt.Fprint(w, "CREATE TABLE users (id int);")
		case "/backup/old/":
			page(w, 200, `<h1>Index of /backup/old</h1><a href="site.zip">site.zip</a>`)
		case "/backup/old/site.zip":
			fmt.Fprint(w, "PK\x03\x04")
		case "/backup/old":
			http.Redirect(w, r, "/backup/old/", http.StatusMovedPermanently)
		default:
			page(w, 404, "<h1>Not Found</h1>")
		}
	}))
	defer srv.Close()
	d := New(testEngine(), Options{BaseURL: srv.URL, Wordlist: bigWordlist(1000, "backup"), CalibrationN: 6, MaxDepth: 3})
	res, _ := d.Run(context.Background(), "/")
	got := strings.Join(foundPaths(srv.URL, res), " ")
	for _, want := range []string{"/backup/db-2024-xq7.sql", "/backup/old/site.zip"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing listed file %s: %s", want, got)
		}
	}
	if n := inside.Load(); n > 10 {
		t.Errorf("%d requests inside /backup/ — the listed folder was fuzzed instead of read", n)
	}
}

func TestListingIsNotAlsoAnExposedCopy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			page(w, 200, "<h1>Acme</h1><p>welcome to the acme company website, have a look around</p>")
		case "/backup/":
			page(w, 200, `<h1>Index of /backup</h1><a href="db.sql">db.sql</a> <a href="site.tar.gz">site.tar.gz</a>`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	f := ScanExposedCopies(context.Background(), testEngine(), srv.URL, []Result{{URL: srv.URL + "/backup", Status: 301, RedirectTo: "/backup/"}})
	if len(f) != 0 {
		t.Errorf("directory listing also reported as exposed copy: %+v", f)
	}
}
