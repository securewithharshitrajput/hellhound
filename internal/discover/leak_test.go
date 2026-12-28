package discover

import (
	"context"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestRunDoesNotLeakGoroutines runs several full scans back to back and
// checks the goroutine count settles back down afterward. The engine
// spawns worker pools (Run) and bounded goroutine batches (DoAll) per
// scanDir call; a leak here would mean every scan leaves worker
// goroutines parked forever, growing unbounded in a long-lived process
// (e.g. embedding this package in a long-running service, or a `-loop`
// style wrapper script).
func TestRunDoesNotLeakGoroutines(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			w.Write([]byte("<html>admin panel</html>"))
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()

	words := make([]string, 50)
	for i := range words {
		words[i] = "word"
	}
	words[0] = "admin"

	// One engine reused across every scan — matching how the real CLI
	// actually works (cmd/hellhound constructs exactly one engine.Engine
	// per process invocation, then exits). A fresh engine per call would
	// also create a fresh http.Transport each time, whose pooled
	// keep-alive connections carry their own background reader
	// goroutines that persist until that Transport's idle connections are
	// explicitly closed — a real thing to know about for anyone embedding
	// this package in a long-running service, but a test artifact here,
	// not a scanDir/Run leak. Reusing one engine isolates the question
	// that actually matters for the CLI: does repeated scanning leak
	// goroutines within a single engine's lifetime?
	eng := testEngine()
	runOnce := func() {
		d := New(eng, Options{
			BaseURL:      srv.URL,
			Wordlist:     words,
			CalibrationN: 6,
			MaxDepth:     0,
		})
		if _, err := d.Run(context.Background(), "/"); err != nil {
			t.Fatalf("Run: %v", err)
		}
	}

	// Warm up once so any one-time setup goroutines (e.g. the Go runtime's
	// own internal pools) don't get mistaken for a leak from our code.
	runOnce()
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	baseline := runtime.NumGoroutine()

	for i := 0; i < 20; i++ {
		runOnce()
	}
	runtime.GC()
	time.Sleep(100 * time.Millisecond) // let any slow-to-exit goroutines finish
	after := runtime.NumGoroutine()

	// Allow a small margin (a few goroutines) for scheduler/runtime noise,
	// but 20 scans leaking even a handful of goroutines each would show up
	// as a large, unmistakable jump, not noise.
	if after > baseline+5 {
		t.Errorf("goroutine count grew from %d to %d after 20 scans — possible leak", baseline, after)
	}
}

// The paths that end a scan early — a cancel mid-scan, a session that
// expired and was not renewed, a crawl stopped mid-page — must not leave
// workers, held answers or render calls parked either.
func TestEarlyStopsDoNotLeakGoroutines(t *testing.T) {
	app := &expiringApp{budget: 120}
	guarded := httptest.NewServer(app)
	defer guarded.Close()
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/w") {
			time.Sleep(20 * time.Millisecond)
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><a href="/a">a</a><a href="/b">b</a><a href="/c">c</a></html>`))
	}))
	defer slow.Close()

	eng := cookieEngine("first")
	cycle := func() {
		// cancelled mid-scan
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		New(eng, Options{BaseURL: slow.URL, Wordlist: manyWords(2000), CalibrationN: 6}).Run(ctx, "/")
		cancel()
		// the session expires and the operator does not renew it
		app.used.Store(0)
		eng.SetHeaders(map[string]string{"Cookie": "sid=first"})
		g := guardFor(t, eng, guarded.URL, func(context.Context, Expiry) bool { return false })
		d := New(eng, Options{BaseURL: guarded.URL, Wordlist: manyWords(400), CalibrationN: 6, Session: g})
		d.Run(context.Background(), "/")
		if !d.SessionExpired() {
			t.Fatal("the session did not expire: the test is not exercising the stop")
		}
		// a crawl whose renderer is still busy when the crawl is cancelled
		ctx, cancel = context.WithTimeout(context.Background(), 80*time.Millisecond)
		CrawlOpts(ctx, eng, slow.URL, CrawlConfig{MaxDepth: 2, MaxPages: 50, Render: func(ctx context.Context, u string) (Rendered, error) {
			<-ctx.Done()
			return Rendered{}, ctx.Err()
		}})
		cancel()
	}
	cycle()
	eng.Close()
	runtime.GC()
	time.Sleep(100 * time.Millisecond)
	baseline := runtime.NumGoroutine()
	for i := 0; i < 8; i++ {
		cycle()
	}
	eng.Close() // idle keep-alive readers are the transport's, not a leak
	deadline := time.Now().Add(3 * time.Second)
	after := runtime.NumGoroutine()
	for after > baseline+5 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		runtime.GC()
		after = runtime.NumGoroutine()
	}
	if after > baseline+5 {
		buf := make([]byte, 1<<20)
		t.Errorf("goroutines grew from %d to %d after 8 early-stop cycles\n%s", baseline, after, buf[:runtime.Stack(buf, true)])
	}
}
