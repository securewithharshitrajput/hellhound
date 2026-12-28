package discover

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestCrawlFollowsMultiHopLinks proves the thing a wordlist fuzzer
// structurally cannot do: reach a page that is only LINKED (not guessable)
// and is more than one hop from the start. The link graph here is
//
//	/  ->  /hub  ->  /deep-a1b2c3-report  (unguessable slug, depth 2)
//
// with the deep page linking nowhere further. A fuzzer never finds
// /deep-a1b2c3-report; a single-hop homepage scrape never finds it either
// (it's not linked from "/"); only real multi-hop crawling reaches it.
func TestCrawlFollowsMultiHopLinks(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body><a href="/hub">hub</a> <a href="/about">about</a></body></html>`))
	})
	mux.HandleFunc("/hub", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body><a href="/deep-a1b2c3-report">secret report</a></body></html>`))
	})
	mux.HandleFunc("/about", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body>about us</body></html>`))
	})
	mux.HandleFunc("/deep-a1b2c3-report", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body>CONFIDENTIAL quarterly report</body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	results := Crawl(context.Background(), testEngine(), srv.URL, 3, 100)

	got := map[string]int{}
	for _, r := range results {
		got[r.URL] = r.Depth
	}
	if _, ok := got[srv.URL+"/hub"]; !ok {
		t.Errorf("expected to crawl /hub (depth 1), results: %v", got)
	}
	if _, ok := got[srv.URL+"/about"]; !ok {
		t.Errorf("expected to crawl /about (depth 1), results: %v", got)
	}
	if d, ok := got[srv.URL+"/deep-a1b2c3-report"]; !ok {
		t.Errorf("expected to reach the 2-hop-only /deep-a1b2c3-report, results: %v", got)
	} else if d != 2 {
		t.Errorf("/deep-a1b2c3-report found at depth %d, want 2", d)
	}
	// The start page itself is never reported as a finding.
	if _, ok := got[srv.URL]; ok {
		t.Errorf("start page should not be reported as a crawl finding")
	}
}

// TestCrawlStaysInScope verifies cross-origin links are never followed.
func TestCrawlStaysInScope(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body>
			<a href="/local-page">local</a>
			<a href="https://evil.example.com/external">external</a>
			<a href="//cdn.example.com/lib.js">protocol-relative external</a>
		</body></html>`))
	})
	mux.HandleFunc("/local-page", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body>local page</body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	results := Crawl(context.Background(), testEngine(), srv.URL, 3, 100)
	for _, r := range results {
		if !strings.HasPrefix(r.URL, srv.URL) {
			t.Errorf("crawled an out-of-scope URL: %s", r.URL)
		}
	}
	found := false
	for _, r := range results {
		if r.URL == srv.URL+"/local-page" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected the in-scope /local-page to be crawled, got %v", results)
	}
}

// TestCrawlRespectsMaxDepth confirms the depth bound actually stops the walk.
func TestCrawlRespectsMaxDepth(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body><a href="/one">one</a></body></html>`))
	})
	mux.HandleFunc("/one", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body><a href="/two">two</a></body></html>`))
	})
	mux.HandleFunc("/two", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body>too deep</body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	results := Crawl(context.Background(), testEngine(), srv.URL, 1, 100)
	for _, r := range results {
		if r.URL == srv.URL+"/two" {
			t.Errorf("/two is 2 hops deep but was reached with maxDepth=1")
		}
	}
}

func TestExtractLinksSkipsNonNavigableSchemes(t *testing.T) {
	body := []byte(`<html><body>
		<a href="/real">real</a>
		<a href="mailto:x@y.com">mail</a>
		<a href="tel:+123">call</a>
		<a href="javascript:void(0)">js</a>
		<img src="data:image/png;base64,AAAA">
		<form action="/submit">
	</body></html>`)
	got := extractLinks(body)
	want := map[string]bool{"/real": true, "/submit": true}
	if len(got) != len(want) {
		t.Fatalf("got %v, want keys %v", got, want)
	}
	for _, g := range got {
		if !want[g] {
			t.Errorf("unexpected link extracted: %q", g)
		}
	}
}

// TestCrawlHandlesLinkCycles ensures a page graph with cycles (A links B,
// B links back to A, A links to itself) terminates instead of looping
// forever — the `seen` set must dedupe already-visited URLs.
func TestCrawlHandlesLinkCycles(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body><a href="/">self</a> <a href="/b">b</a></body></html>`))
	})
	mux.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body><a href="/">home</a> <a href="/b">self</a></body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	done := make(chan []CrawlResult, 1)
	go func() {
		done <- Crawl(context.Background(), testEngine(), srv.URL, 5, 100)
	}()
	select {
	case results := <-done:
		// /b visited exactly once despite being linked from multiple places.
		count := 0
		for _, r := range results {
			if r.URL == srv.URL+"/b" {
				count++
			}
		}
		if count != 1 {
			t.Errorf("/b should be reported exactly once despite cycles, got %d", count)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Crawl did not terminate on a cyclic link graph within 5s")
	}
}

func TestWordsFromCrawl(t *testing.T) {
	results := []CrawlResult{
		{URL: "http://t/api/v2/billing-export"},
		{URL: "http://t/about"},
		{URL: "http://t/static/app.js"}, // app.js has a dot -> skipped as a leaf asset
		{URL: "http://t/api/v2/users"},  // "api","v2" already seen; "users" new
	}
	got := WordsFromCrawl(results)
	want := map[string]bool{"api": true, "v2": true, "billing-export": true, "about": true, "static": true, "users": true}
	if len(got) != len(want) {
		t.Fatalf("got %v (%d), want %d distinct segments", got, len(got), len(want))
	}
	for _, g := range got {
		if !want[g] {
			t.Errorf("unexpected segment %q", g)
		}
		if g == "app.js" {
			t.Errorf("file-like segment app.js should have been skipped")
		}
	}
}

// A GET search form should be submitted with its default values so the crawl
// reaches the result page (and whatever it links to). A POST form must never
// be submitted.
func TestCrawlSubmitsGETFormNotPOST(t *testing.T) {
	var posts atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body>
			<form action="/search" method="get"><input name="q" value="widgets"></form>
			<form action="/login" method="post"><input name="user"><input type="password" name="pass"></form>
		</body></html>`))
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Query().Get("q") == "widgets" {
			w.Write([]byte(`<a href="/products/sku-9f8e7d6c">top result</a>`))
			return
		}
		w.Write([]byte(`no results`))
	})
	mux.HandleFunc("/products/sku-9f8e7d6c", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`the widget product page`))
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts.Add(1)
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`login`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	results := Crawl(context.Background(), testEngine(), srv.URL, 3, 100)
	got := map[string]bool{}
	for _, r := range results {
		got[r.URL] = true
	}
	if !got[srv.URL+"/search?q=widgets"] {
		t.Errorf("GET form was not submitted with its default value; results: %v", got)
	}
	if !got[srv.URL+"/products/sku-9f8e7d6c"] {
		t.Errorf("result page linked from the submitted form was not crawled; results: %v", got)
	}
	if n := posts.Load(); n != 0 {
		t.Errorf("POST form was submitted %d time(s), want 0", n)
	}
}

func TestRootDomain(t *testing.T) {
	cases := map[string]string{
		"www.example.com": "example.com", "api.shop.example.co.uk": "example.co.uk", "example.com": "example.com",
		"localhost": "localhost", "127.0.0.1": "127.0.0.1", "a.b.c.example.io": "example.io", "x.example.com.au": "example.com.au",
	}
	for in, want := range cases {
		if got := RootDomain(in); got != want {
			t.Errorf("RootDomain(%s) = %s, want %s", in, got, want)
		}
	}
	if !InRootDomain("api.example.com:8443", "example.com") || InRootDomain("evil-example.com", "example.com") || InRootDomain("example.com.evil.net", "example.com") {
		t.Error("InRootDomain matched the wrong hosts")
	}
}

// The crawl's host scope: the start host only, or with Subdomains also its
// root domain and every subdomain — never a lookalike host.
func TestCrawlSubdomainScope(t *testing.T) {
	base, _ := url.Parse("http://www.shop.test/")
	for _, c := range []struct {
		sub  bool
		host string
		want bool
	}{
		{false, "www.shop.test", true}, {false, "api.shop.test", false},
		{true, "api.shop.test", true}, {true, "shop.test", true}, {true, "a.b.shop.test", true},
		{true, "evil.test", false}, {true, "shop.test.evil.net", false}, {true, "evilshop.test", false},
	} {
		got := resolveIn(base, "http://"+c.host+"/x", crawlHostTest(base, c.sub)) != nil
		if got != c.want {
			t.Errorf("subdomains=%v host %s: in scope = %v, want %v", c.sub, c.host, got, c.want)
		}
	}
}

// TestCrawlIgnoresNextRSCCacheBuster: Next.js adds "?_rsc=<random>" to every
// client-side navigation. Each value is the same page, so the crawl must
// request and list it once, without the parameter, while a real parameter
// next to it is kept.
func TestCrawlIgnoresNextRSCCacheBuster(t *testing.T) {
	var aHits, bHits atomic.Int32
	var badQuery atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("_rsc") {
			badQuery.Store(r.URL.String())
		}
		switch r.URL.Path {
		case "/":
			page(w, 200, `<a href="/a?_rsc=one">1</a><a href="/a?_rsc=two">2</a><a href="/a">3</a>`+
				`<a href="/b?_rsc=x&id=3">4</a><a href="/b?id=3&_rsc=y">5</a>`)
		case "/a":
			aHits.Add(1)
			page(w, 200, `<a href="/a?_rsc=three">self</a>`)
		case "/b":
			bHits.Add(1)
			if r.URL.Query().Get("id") != "3" {
				t.Errorf("/b lost its real parameter: %s", r.URL)
			}
			page(w, 200, "b")
		default:
			page(w, 404, "nf")
		}
	}))
	defer srv.Close()
	res := Crawl(context.Background(), testEngine(), srv.URL, 3, 50)
	if q, _ := badQuery.Load().(string); q != "" {
		t.Errorf("crawl sent the cache-buster: %s", q)
	}
	if aHits.Load() != 1 || bHits.Load() != 1 {
		t.Errorf("want /a and /b requested once each, got %d and %d", aHits.Load(), bHits.Load())
	}
	for _, r := range res {
		if strings.Contains(r.URL, "_rsc") {
			t.Errorf("result keeps the cache-buster: %s", r.URL)
		}
	}
	if len(res) != 2 {
		t.Errorf("want 2 pages, got %d: %+v", len(res), res)
	}
}

func TestWithoutCacheBusters(t *testing.T) {
	cases := map[string]string{
		"https://h/go/login?_rsc=Sdev7PUlRw12F58X":  "https://h/go/login",
		"https://h/contact?type=onboard&_rsc=bME4Q": "https://h/contact?type=onboard",
		"https://h/api?q=":                          "https://h/api?q=",
		"https://h/plain":                           "https://h/plain",
		"https://h/x?rsc=1":                         "https://h/x?rsc=1", // only the exact name
	}
	for in, want := range cases {
		if got := withoutCacheBusters(in); got != want {
			t.Errorf("withoutCacheBusters(%q) = %q, want %q", in, got, want)
		}
	}
	a := Form{Method: "GET", Action: "https://h/go/login", HasPassword: true}
	b := Form{Method: "GET", Action: "https://h/go/login?_rsc=abc", HasPassword: true}
	if formKey(a) != formKey(b) {
		t.Errorf("login form on the _rsc page counted as a second form: %q vs %q", formKey(a), formKey(b))
	}
	u1, _ := url.Parse("https://h/a?_rsc=1&id=2")
	u2, _ := url.Parse("https://h/a?id=9")
	if canonicalURL(u1) != canonicalURL(u2) {
		t.Errorf("canonicalURL keeps _rsc: %q vs %q", canonicalURL(u1), canonicalURL(u2))
	}
}
