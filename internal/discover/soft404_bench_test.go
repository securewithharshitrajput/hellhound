package discover

import (
	"context"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/securewithharshitrajput/hellhound/internal/engine"
	"github.com/securewithharshitrajput/hellhound/internal/wordlist"
)

// The soft-404 shop from bench/sites.go: every unknown path answers 200
// with a "not found" page that echoes the path and recommends a random
// number of random products, with a request id and a nanosecond
// timestamp, so its size, words and lines all change on every request.
// It is the slowest case for calibration, so it is the one to watch.

var shopTruth = []string{"/admin", "/api", "/dashboard", "/debug", "/export", "/internal", "/login"}

func shopServer(reqs *atomic.Int64) *httptest.Server { return shopServerSeed(reqs, 7) }

// shopServerSeed is the shop with its recommendations drawn from seed.
func shopServerSeed(reqs *atomic.Int64, seed int64) *httptest.Server {
	products := []string{"Blue Mug", "Red Kettle", "Oak Desk", "Steel Lamp", "Wool Rug", "Glass Vase", "Linen Shirt",
		"Canvas Bag", "Leather Belt", "Ceramic Bowl", "Copper Pan", "Bamboo Tray", "Silk Scarf", "Cotton Towel",
		"Iron Skillet", "Walnut Shelf", "Marble Coaster", "Velvet Cushion", "Brass Clock", "Pine Stool"}
	var mu sync.Mutex
	rng := rand.New(rand.NewSource(seed))
	html := func(w http.ResponseWriter, code int, title, body string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(code)
		fmt.Fprintf(w, "<!doctype html><html><head><title>%s</title></head><body>%s</body></html>", title, body)
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqs.Add(1)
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
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"status":"ok","version":"2.0"}`)
			return
		case "/debug":
			html(w, 200, "Debug toolbar", `<h1>Debug toolbar</h1><pre>SQL queries: 14  Cache hits: 3  Template: home.html</pre>`)
			return
		case "/internal":
			html(w, 403, "Forbidden", "<h1>403 Forbidden</h1>")
			return
		case "/export":
			w.Header().Set("Content-Type", "text/csv")
			fmt.Fprint(w, "id,email,total\n1,a@example.com,30\n2,b@example.com,12\n")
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
	}))
}

type shopRun struct {
	requests        int64
	elapsed         time.Duration
	allocBytes      uint64
	allocs          uint64
	found, falsePos []string
}

// runShop scans the shop with words at depth 2 (as the benchmark does) and
// scores the result against the known truth.
func runShop(tb testing.TB, words []string) shopRun { return runShopSeed(tb, words, 7) }

func runShopSeed(tb testing.TB, words []string, seed int64) shopRun {
	tb.Helper()
	var reqs atomic.Int64
	srv := shopServerSeed(&reqs, seed)
	defer srv.Close()
	cfg := engine.DefaultConfig()
	cfg.Concurrency = 40
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	res, err := New(engine.New(cfg), Options{BaseURL: srv.URL, Wordlist: words, CalibrationN: 6, MaxDepth: 2}).Run(context.Background(), "/")
	el := time.Since(start)
	runtime.ReadMemStats(&after)
	if err != nil {
		tb.Fatal(err)
	}
	truth := map[string]bool{}
	for _, p := range shopTruth {
		truth[p] = true
	}
	run := shopRun{requests: reqs.Load(), elapsed: el, allocBytes: after.TotalAlloc - before.TotalAlloc, allocs: after.Mallocs - before.Mallocs}
	seen := map[string]bool{}
	for _, r := range res {
		p := strings.TrimPrefix(r.URL, srv.URL)
		if seen[p] {
			continue
		}
		seen[p] = true
		if truth[p] {
			run.found = append(run.found, p)
		} else {
			run.falsePos = append(run.falsePos, p)
		}
	}
	sort.Strings(run.found)
	sort.Strings(run.falsePos)
	return run
}

// shopWords is a fixed list: the built-in seed, the shop's real paths and
// synthetic misses, so the test needs no external wordlist.
func shopWords(n int) []string {
	words := append([]string{"admin", "api", "dashboard", "debug", "export", "internal", "login"}, wordlist.Seed...)
	for i := 0; i < n; i++ {
		words = append(words, fmt.Sprintf("page%dz", i))
	}
	return wordlist.Merge(words)
}

// Always on: the shop must give every real path and nothing else.
func TestSoft404ShopAccuracy(t *testing.T) {
	run := runShop(t, shopWords(1500))
	if len(run.found) != len(shopTruth) || len(run.falsePos) != 0 {
		t.Errorf("found %v (want %v), false positives %v", run.found, shopTruth, run.falsePos)
	}
}

// The shop's not-found pages recommend random products, so what each
// directory's calibration sees depends on the draw. Across many draws not
// one not-found page may be reported: a subdirectory takes the site's
// not-found vocabulary, and sampling goes on until it stops growing.
// Before both, about one draw in seven let some through (and a not-found
// page taken for a directory was then scanned in turn, up to 122 false
// positives in one run).
func TestSoft404ShopAccuracyAcrossSeeds(t *testing.T) {
	if testing.Short() {
		t.Skip("30 scans")
	}
	words := shopWords(1500)
	bad := 0
	for seed := int64(1); seed <= 30; seed++ {
		run := runShopSeed(t, words, seed)
		if len(run.found) != len(shopTruth) || len(run.falsePos) != 0 {
			bad++
			t.Errorf("seed %d: found %v, false positives %v", seed, run.found, run.falsePos)
		}
	}
	if bad > 0 {
		t.Logf("%d of 30 draws went wrong", bad)
	}
}

// Opt-in measurement on a real wordlist:
//
//	HH_PERF_WORDLIST=~/SecLists/Discovery/Web-Content/common.txt go test ./internal/discover/ -run Soft404Perf -v
func TestSoft404Perf(t *testing.T) {
	path := os.Getenv("HH_PERF_WORDLIST")
	if path == "" {
		t.Skip("set HH_PERF_WORDLIST to a wordlist file to measure")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var user []string
	for _, l := range strings.Split(string(data), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			user = append(user, l)
		}
	}
	words := wordlist.Merge(wordlist.Seed, user)
	run := runShop(t, words)
	t.Logf("words=%d requests=%d elapsed=%s req/s=%.0f alloc=%.1fMB allocs=%d found=%d/%d false_positives=%d %v",
		len(words), run.requests, run.elapsed.Round(time.Millisecond), float64(run.requests)/run.elapsed.Seconds(),
		float64(run.allocBytes)/(1<<20), run.allocs, len(run.found), len(shopTruth), len(run.falsePos), run.falsePos)
}

func BenchmarkSoft404Scan(b *testing.B) {
	words := shopWords(4000)
	b.ReportAllocs()
	var reqs int64
	for i := 0; i < b.N; i++ {
		run := runShop(b, words)
		reqs += run.requests
	}
	b.ReportMetric(float64(reqs)/b.Elapsed().Seconds(), "req/s")
}
