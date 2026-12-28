package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func hangingServer(t *testing.T) *httptest.Server {
	t.Helper()
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	t.Cleanup(func() { close(release); srv.Close() })
	return srv
}

func throttleEngine(timeout time.Duration, throttled *atomic.Int64) *Engine {
	cfg := DefaultConfig()
	cfg.Concurrency = 10
	cfg.Timeout = timeout
	cfg.AutoThrottle = true
	cfg.OnThrottle = func(int, int) { throttled.Add(1) }
	return New(cfg)
}

// A burst of ordinary timeouts slows the scan down.
func TestAutoThrottleTriggersOnTimeoutBurst(t *testing.T) {
	srv := hangingServer(t)
	var throttled atomic.Int64
	eng := throttleEngine(150*time.Millisecond, &throttled)
	reqs := make([]Request, 8)
	for i := range reqs {
		reqs[i] = Request{Method: "GET", URL: srv.URL}
	}
	eng.DoAll(context.Background(), reqs)
	if throttled.Load() == 0 || eng.Throttles.Load() == 0 {
		t.Errorf("8 timeouts did not trigger a slowdown (callbacks=%d)", throttled.Load())
	}
}

// Optional probes with their own short timeout expire without counting as
// the target struggling, and expire at their own limit, not the engine's.
func TestPerRequestTimeoutDoesNotThrottle(t *testing.T) {
	srv := hangingServer(t)
	var throttled atomic.Int64
	eng := throttleEngine(5*time.Second, &throttled)
	reqs := make([]Request, 8)
	for i := range reqs {
		reqs[i] = Request{Method: "POST", URL: srv.URL, Timeout: 100 * time.Millisecond}
	}
	start := time.Now()
	resps := eng.DoAll(context.Background(), reqs)
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("short per-request timeout was not honoured: took %s", d)
	}
	for _, r := range resps {
		if r.Err == nil {
			t.Fatal("expected a timeout error")
		}
	}
	if throttled.Load() != 0 || eng.Throttles.Load() != 0 {
		t.Errorf("optional-probe timeouts slowed the scan down")
	}
}

// A per-request timeout can only shorten the engine's, never lengthen it.
func TestPerRequestTimeoutCannotExceedEngineTimeout(t *testing.T) {
	srv := hangingServer(t)
	var throttled atomic.Int64
	eng := throttleEngine(150*time.Millisecond, &throttled)
	start := time.Now()
	r := eng.Do(context.Background(), Request{Method: "GET", URL: srv.URL, Timeout: time.Minute})
	if r.Err == nil || time.Since(start) > 2*time.Second {
		t.Errorf("engine timeout not enforced: err=%v after %s", r.Err, time.Since(start))
	}
}

// A server that answers 429 above 50 requests a second: every request must
// end with a real answer, and the engine should settle near the allowed
// rate instead of burning a request on every 429.
func TestRateLimitSettlesAtAllowedRate(t *testing.T) {
	var mu sync.Mutex
	var window time.Time
	count := 0
	var served, limited atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		now := time.Now()
		if now.Sub(window) >= time.Second {
			window, count = now, 0
		}
		count++
		over := count > 50
		mu.Unlock()
		if over {
			limited.Add(1)
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(429)
			return
		}
		served.Add(1)
		w.WriteHeader(200)
	}))
	defer srv.Close()
	cfg := DefaultConfig()
	cfg.Concurrency = 40
	var settled atomic.Int64
	cfg.OnRateLimit = func(r int) { settled.Store(int64(r)) }
	eng := New(cfg)
	reqs := make([]Request, 250)
	for i := range reqs {
		reqs[i] = Request{Method: "GET", URL: srv.URL}
	}
	for _, r := range eng.DoAll(context.Background(), reqs) {
		if r.Err != nil || r.Status != 200 {
			t.Fatalf("request ended with status %d err %v; every path should get a real answer", r.Status, r.Err)
		}
	}
	if settled.Load() == 0 || settled.Load() > 50 {
		t.Errorf("settled rate = %d, want a rate at or below the server's 50/s", settled.Load())
	}
	// Pause-and-burst wastes roughly one 429 per success; settling should
	// keep the waste well below that.
	if limited.Load() > served.Load()/2 {
		t.Errorf("%d 429s for %d successes — the engine kept tripping the limit", limited.Load(), served.Load())
	}
}

// A request body is sent once, with a length — a server that reads the
// whole form must answer immediately, not wait for an endless body.
func TestPostBodyIsSentOnce(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.ContentLength != int64(len("user=admin&pass=x")) || r.FormValue("pass") != "x" {
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()
	cfg := DefaultConfig()
	cfg.Timeout = 2 * time.Second
	start := time.Now()
	r := New(cfg).Do(context.Background(), Request{Method: "POST", URL: srv.URL, Body: []byte("user=admin&pass=x"),
		Header: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}})
	if r.Err != nil || r.Status != 200 || time.Since(start) > time.Second {
		t.Errorf("POST: status %d err %v after %s", r.Status, r.Err, time.Since(start))
	}
}

// With Session on, a cookie set on the first answer is sent back on the
// next request; without it, it is not.
func TestSessionKeepsCookies(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("gate"); err == nil && c.Value == "ok" {
			w.WriteHeader(200)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "gate", Value: "ok", Path: "/"})
		w.WriteHeader(403)
	}))
	defer srv.Close()
	for _, session := range []bool{false, true} {
		cfg := DefaultConfig()
		cfg.Session = session
		eng := New(cfg)
		eng.Do(context.Background(), Request{Method: "GET", URL: srv.URL + "/"})
		second := eng.Do(context.Background(), Request{Method: "GET", URL: srv.URL + "/page"})
		if want := map[bool]int{false: 403, true: 200}[session]; second.Status != want {
			t.Errorf("session=%v: second request got %d, want %d", session, second.Status, want)
		}
	}
}

func TestDelayPausesEachRequest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	cfg := DefaultConfig()
	cfg.Concurrency = 1
	cfg.DelayMin, cfg.DelayMax = 50*time.Millisecond, 80*time.Millisecond
	reqs := make([]Request, 4)
	for i := range reqs {
		reqs[i] = Request{Method: "GET", URL: srv.URL}
	}
	start := time.Now()
	New(cfg).DoAll(context.Background(), reqs)
	if el := time.Since(start); el < 200*time.Millisecond || el > 2*time.Second {
		t.Errorf("4 requests with a 50-80ms delay took %s", el)
	}
}

// SetRate takes effect mid-run, and 0 removes the limit.
func TestSetRateAtRuntime(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	eng := New(DefaultConfig())
	batch := func(n int) time.Duration {
		reqs := make([]Request, n)
		for i := range reqs {
			reqs[i] = Request{Method: "GET", URL: srv.URL}
		}
		start := time.Now()
		eng.DoAll(context.Background(), reqs)
		return time.Since(start)
	}
	if d := batch(30); d > time.Second {
		t.Fatalf("unlimited batch took %s", d)
	}
	eng.SetRate(20)
	if eng.RatePerSec() != 20 {
		t.Errorf("RatePerSec = %d, want 20", eng.RatePerSec())
	}
	if d := batch(21); d < 900*time.Millisecond {
		t.Errorf("21 requests at 20/s took only %s", d)
	}
	eng.SetRate(0)
	if eng.RatePerSec() != 0 {
		t.Errorf("RatePerSec after SetRate(0) = %d", eng.RatePerSec())
	}
	if d := batch(30); d > time.Second {
		t.Errorf("after removing the limit, batch took %s", d)
	}
}
