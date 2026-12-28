// Package engine is the concurrent HTTP request layer: a worker pool that
// fetches URLs with bounded concurrency and backs off when the target pushes
// back (429 / 503). It knows nothing about discovery logic — it just fetches.
package engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// limiter enforces a minimum spacing between request STARTS so no more than
// ratePerSec requests begin per second, shared across all workers. It's a
// small dependency-free token-spacing limiter (the project pulls in no
// external modules): each caller reserves the next time slot under a brief
// lock, then sleeps until it, so in-flight concurrency is unaffected — only
// the rate at which new requests launch is capped.
type limiter struct {
	mu       sync.Mutex
	interval time.Duration
	next     time.Time
}

func newLimiter(ratePerSec int) *limiter {
	return &limiter{interval: time.Second / time.Duration(ratePerSec)}
}

// setRate changes the limit; it applies to the next reservation.
func (l *limiter) setRate(ratePerSec int) {
	l.mu.Lock()
	l.interval = time.Second / time.Duration(ratePerSec)
	l.mu.Unlock()
}

// perSec returns the current limit in requests per second.
func (l *limiter) perSec() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return int(time.Second / l.interval)
}

// wait blocks until this caller's reserved slot, or until ctx is done.
func (l *limiter) wait(ctx context.Context) {
	l.mu.Lock()
	now := time.Now()
	slot := l.next
	if slot.Before(now) {
		slot = now
	}
	l.next = slot.Add(l.interval)
	l.mu.Unlock()

	d := time.Until(slot)
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

// Request is a unit of work for the engine.
type Request struct {
	Method string
	URL    string
	Header map[string]string
	Body   []byte
	// HostOverride, if set, sends this value as the request's Host header
	// (virtual-host / SNI-style fuzzing: hitting one IP with many candidate
	// hostnames). This is deliberately a dedicated field rather than just
	// Header["Host"] — Go's net/http treats Host as a special field on
	// http.Request, not a regular header; setting Header["Host"] has no
	// effect on the wire at all, so without this field vhost fuzzing would
	// silently do nothing.
	HostOverride string
	// MaxBody, if larger than the engine's limit, lets this one response be
	// read further (a JavaScript bundle whose router table sits at the end
	// of 1.2 MB of code). It never lowers the engine's limit.
	MaxBody int64
	// Timeout, if set, shortens this request's timeout below the engine's
	// (it can never lengthen it). A request that times out under its own
	// short limit is an optional probe the server ignored, not a sign the
	// target is struggling, so it does not feed auto-throttling.
	Timeout time.Duration
	// Meta rides along so callers can correlate responses with their intent
	// (e.g. "this was a recursion probe for /admin").
	Meta any
}

// Response is the captured result of a Request. Body is read fully and the
// connection reused; for content discovery the bodies are small.
type Response struct {
	Req        Request
	Status     int
	Header     http.Header
	Body       []byte
	Length     int
	Words      int
	Lines      int
	Duration   time.Duration
	RedirectTo string
	// Truncated is true if the body was cut off at cfg.MaxBodyBytes rather
	// than ending naturally. A truncated body commonly breaks downstream
	// JSON parsing (an OpenAPI/GraphQL spec parse failing with no obvious
	// reason) — callers that parse structured content should check this
	// before assuming "parse failed" means "not actually a spec".
	Truncated bool
	// CredGen is the credentials generation the request was sent with
	// (see SetHeaders): 0 until credentials are first renewed.
	CredGen uint64
	Err     error
}

// Config tunes engine behavior.
type Config struct {
	Concurrency    int
	Timeout        time.Duration
	FollowRedirect bool
	MaxBodyBytes   int64
	UserAgent      string
	// RetryOn429 enables adaptive backoff: on a 429/503 the engine pauses all
	// workers, waits (honoring Retry-After when present), and retries once.
	RetryOn429 bool
	// InsecureSkipVerify disables TLS certificate verification. Defaults to
	// false (verify certs) — only set true deliberately, e.g. an operator
	// explicitly opting in via -k to test a dev/staging host with a
	// self-signed cert. Earlier builds of this engine hardcoded this to
	// true unconditionally, which silently defeated certificate validation
	// against every target including production ones; that was wrong and
	// is fixed here.
	InsecureSkipVerify bool
	// DefaultHeaders are merged into every request (lowest precedence —
	// a per-Request.Header entry with the same key wins). Used for
	// operator-supplied headers (-H) such as an auth token or a custom
	// User-Agent override.
	DefaultHeaders map[string]string
	// ProxyURL, when non-empty, routes every request through this HTTP(S)
	// proxy — the standard way to pipe recon through Burp Suite / ZAP for
	// inspection during an engagement (e.g. "http://127.0.0.1:8080").
	// Invalid values are reported by New via NewErr; an empty value means
	// no proxy. Proxying HTTPS through Burp usually also needs
	// InsecureSkipVerify (-k), since Burp presents its own CA.
	ProxyURL string
	// AutoThrottle halves the request rate (and pauses briefly) whenever
	// requests start timing out in bursts — the sign of a target that is
	// struggling or quietly throttling the scan. The rate never goes back
	// up during the run, and never drops below 1 request per second.
	AutoThrottle bool
	// OnThrottle, if set, is told each time AutoThrottle slows down.
	OnThrottle func(newRatePerSec, timeouts int)
	// OnRateLimit, if set, is called when 429 answers make the engine
	// settle on a new request rate (requests/sec).
	OnRateLimit func(newRatePerSec int)
	// Session keeps the cookies the target sets (Set-Cookie) and sends them
	// back, as a browser does: for sites that hand out a session or
	// anti-bot cookie on the first visit and refuse requests without it.
	Session bool
	// DelayMin/DelayMax pause each worker before every request, for a
	// random time between them (ffuf's -p): a target that bans steady
	// machine-like traffic sees irregular gaps instead.
	DelayMin, DelayMax time.Duration
	// RatePerSec caps the number of requests STARTED per second across all
	// workers (0 = unlimited, bounded only by Concurrency). A real
	// requests/sec ceiling, separate from concurrency: it's what keeps a
	// scan under a target's rate-based bot-mitigation / WAF thresholds
	// instead of tripping them, and what makes "slow and quiet" possible.
	RatePerSec int
	// Allow, if set, is consulted before every request; a URL it rejects
	// is never sent and comes back as ErrOutOfScope. This is where scope
	// rules are enforced, so every phase is covered by construction.
	Allow func(rawURL string) bool
}

// ErrOutOfScope is the error of a request the scope guard refused to send.
var ErrOutOfScope = errors.New("out of scope: request not sent")

// DefaultConfig returns sane defaults for authorized scanning.
func DefaultConfig() Config {
	return Config{
		Concurrency:        40,
		Timeout:            10 * time.Second,
		FollowRedirect:     false,
		MaxBodyBytes:       512 * 1024,
		UserAgent:          "hellhound/0.8 (+authorized-testing)",
		RetryOn429:         true,
		InsecureSkipVerify: false,
		AutoThrottle:       true,
	}
}

// Engine runs requests. It is safe to reuse across phases.
type Engine struct {
	cfg Config
	// headers replaces cfg.DefaultHeaders once SetHeaders is called (a
	// renewed session token, mid-scan).
	headers   atomic.Pointer[map[string]string]
	credGen   atomic.Uint64
	client    *http.Client
	transport *http.Transport
	// pause gates all workers during backoff. When closed, work proceeds.
	pauseMu sync.RWMutex
	paused  chan struct{}
	// manual is the operator's pause (Pause/Resume), separate from the
	// automatic backoff pauses above: closed while running.
	manual chan struct{}
	// rate gates request STARTS across all workers; nil when unlimited.
	// Swapped atomically because auto-throttling can install one mid-scan.
	rate atomic.Pointer[limiter]

	// Auto-throttle state.
	thrMu        sync.Mutex
	timeoutTimes []time.Time
	lastThrottle time.Time
	winStart     time.Time
	winSent      int64
	// Throttles counts how many times auto-throttling slowed the scan, for
	// any reason. The three counters below split it by cause, so a message
	// can say why the scan slowed down.
	Throttles atomic.Int64
	// TimeoutSlowdowns: a burst of request timeouts.
	TimeoutSlowdowns atomic.Int64
	// RateLimitSlowdowns: the server answered 429 Too Many Requests.
	RateLimitSlowdowns atomic.Int64
	// BlockSlowdowns: a caller saw a firewall block page (SlowDown).
	BlockSlowdowns atomic.Int64
	// ceiling is the operator's rate (-rate, or SetRate): automatic
	// recovery after 429s never raises the rate above it. 0 means none.
	ceiling atomic.Int64

	// 429 adaptation: recent successful answers are timed so a rate limit
	// can be met at the rate the server actually allows.
	okMu      sync.Mutex
	okTimes   []time.Time // when recent successful answers arrived
	last429   time.Time   // when the last 429 arrived
	lastRaise time.Time   // when the rate was last raised again
	rlLimited bool        // the current rate limit was set from 429s

	Sent     atomic.Int64
	Backoffs atomic.Int64
	// Blocked counts requests refused by cfg.Allow.
	Blocked atomic.Int64
}

// New builds an Engine with a tuned transport (connection reuse, HTTP/2).
// It ignores an invalid ProxyURL (falling back to no proxy); use NewErr if
// you want a malformed proxy value to be reported rather than silently
// dropped.
func New(cfg Config) *Engine {
	e, _ := NewErr(cfg)
	return e
}

// NewErr is New but returns an error for a malformed ProxyURL. The Engine
// is still returned (usable, just without the bad proxy) so a caller can
// choose to warn-and-continue; the CLI treats a bad -x as fatal.
func NewErr(cfg Config) (*Engine, error) {
	// Clamp values that would otherwise deadlock (zero workers), panic
	// (negative channel size) or hang forever (no timeout). The CLI rejects
	// these up front; this keeps library callers safe too.
	def := DefaultConfig()
	if cfg.Concurrency < 1 {
		cfg.Concurrency = 1
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = def.Timeout
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = def.MaxBodyBytes
	}
	if cfg.UserAgent == "" {
		cfg.UserAgent = def.UserAgent
	}
	tr := &http.Transport{
		MaxIdleConns:        cfg.Concurrency * 2,
		MaxIdleConnsPerHost: cfg.Concurrency * 2,
		IdleConnTimeout:     30 * time.Second,
		ForceAttemptHTTP2:   true,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: cfg.InsecureSkipVerify},
	}
	var proxyErr error
	if cfg.ProxyURL != "" {
		pu, err := url.Parse(cfg.ProxyURL)
		if err != nil || pu.Host == "" {
			proxyErr = fmt.Errorf("invalid proxy URL %q (expected e.g. http://127.0.0.1:8080)", cfg.ProxyURL)
		} else {
			// HTTP/2 to the ORIGIN plus an HTTP/1.1 CONNECT proxy can
			// interact badly in net/http; disabling forced-HTTP2 when a
			// proxy is set keeps the common Burp/ZAP path reliable (they
			// speak HTTP/1.1 anyway).
			tr.ForceAttemptHTTP2 = false
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	var jar http.CookieJar
	if cfg.Session {
		jar, _ = cookiejar.New(nil)
	}
	e := &Engine{
		cfg:       cfg,
		transport: tr,
		client: &http.Client{
			Transport: tr,
			Jar:       jar,
			Timeout:   cfg.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				if cfg.FollowRedirect {
					return nil
				}
				return http.ErrUseLastResponse
			},
		},
	}
	if cfg.RatePerSec > 0 {
		e.rate.Store(newLimiter(cfg.RatePerSec))
		e.ceiling.Store(int64(cfg.RatePerSec))
	}
	e.winStart = time.Now()
	ready := make(chan struct{})
	close(ready)
	e.paused = ready
	e.manual = ready
	return e, proxyErr
}

// Close releases pooled idle connections. The CLI itself never needs to
// call this — cmd/hellhound creates exactly one Engine per process and the
// OS reclaims everything on exit — but a long-lived caller that creates
// and discards multiple Engines (a library embedder, a service handling
// many scan requests) must call Close on each one when done with it, or
// its kept-alive idle connections — and the background goroutines each
// one holds open waiting to read a response — persist forever. Confirmed
// directly: creating 20 Engines without closing any of them leaked ~45
// goroutines each (900+ total) in a test run; reusing one Engine across
// the same 20 scans leaked none.
func (e *Engine) Close() {
	e.transport.CloseIdleConnections()
}

// Run consumes reqs and emits responses. It blocks until reqs is closed and
// all in-flight work drains, then closes the returned channel.
func (e *Engine) Run(ctx context.Context, reqs <-chan Request) <-chan Response {
	out := make(chan Response, e.cfg.Concurrency)
	var wg sync.WaitGroup
	for i := 0; i < e.cfg.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for req := range reqs {
				select {
				case <-ctx.Done():
					return
				default:
				}
				e.waitIfPaused(ctx)
				out <- e.do(ctx, req)
			}
		}()
	}
	go func() {
		wg.Wait()
		close(out)
	}()
	return out
}

// Do fetches a single request directly, going through the same backoff/retry
// path as pooled work but WITHOUT spinning up the full worker pool. Use this
// for one-off requests (calibration probes, spec/GraphQL discovery) — routing
// those through Run would launch cfg.Concurrency goroutines to service a
// single item, which is pure overhead repeated on every call.
func (e *Engine) Do(ctx context.Context, r Request) Response {
	e.waitIfPaused(ctx)
	return e.do(ctx, r)
}

// DoAll fetches multiple one-off requests concurrently (bounded by
// cfg.Concurrency) and returns responses in the same order as reqs. Use this
// instead of N sequential Do calls when you have a batch ready up front
// (e.g. calibration's N random-token probes) — sequential Do calls would pay
// N network round-trips back-to-back for no reason.
func (e *Engine) DoAll(ctx context.Context, reqs []Request) []Response {
	out := make([]Response, len(reqs))
	sem := make(chan struct{}, e.cfg.Concurrency)
	var wg sync.WaitGroup
	for i, r := range reqs {
		// Stop launching once the caller cancels; the remaining requests
		// report the cancellation instead of waiting for a free slot.
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			out[i] = Response{Req: r, Err: ctx.Err()}
			continue
		}
		wg.Add(1)
		go func(i int, r Request) {
			defer wg.Done()
			defer func() { <-sem }()
			out[i] = e.Do(ctx, r)
		}(i, r)
	}
	wg.Wait()
	return out
}

func (e *Engine) waitIfPaused(ctx context.Context) {
	for {
		e.pauseMu.RLock()
		ch, man := e.paused, e.manual
		e.pauseMu.RUnlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return
		}
		select {
		case <-man:
			return
		case <-ctx.Done():
			return
		}
	}
}

// Concurrency is the number of requests in flight at most.
func (e *Engine) Concurrency() int { return e.cfg.Concurrency }

// SetHeaders replaces the headers merged into every request from now on
// (the DefaultHeaders of the Config): for credentials renewed mid-scan.
func (e *Engine) SetHeaders(h map[string]string) {
	c := make(map[string]string, len(h))
	for k, v := range h {
		c[k] = v
	}
	e.headers.Store(&c)
	e.credGen.Add(1) // after the store: see once
}

// CredGen is the current credentials generation: it goes up with every
// SetHeaders and SetCookies, and each Response carries the one it was sent
// with.
func (e *Engine) CredGen() uint64 { return e.credGen.Load() }

// Headers returns the headers currently merged into every request.
func (e *Engine) Headers() map[string]string {
	if h := e.headers.Load(); h != nil {
		return *h
	}
	return e.cfg.DefaultHeaders
}

// SetCookies puts cookies for u into the session cookie jar (-session),
// where the target's own Set-Cookie answers keep them up to date. It
// reports false when the engine has no jar.
func (e *Engine) SetCookies(u *url.URL, cookies []*http.Cookie) bool {
	if e.client.Jar == nil {
		return false
	}
	e.client.Jar.SetCookies(u, cookies)
	e.credGen.Add(1)
	return true
}

// waitManual blocks while the operator has paused the engine; false if ctx
// ended first.
func (e *Engine) waitManual(ctx context.Context) bool {
	e.pauseMu.RLock()
	man := e.manual
	e.pauseMu.RUnlock()
	select {
	case <-man:
		return true
	case <-ctx.Done():
		return false
	}
}

// Pause holds every new request until Resume (the interactive console's
// pause). Requests already sent finish normally. Pausing twice is harmless.
func (e *Engine) Pause() {
	e.pauseMu.Lock()
	defer e.pauseMu.Unlock()
	select {
	case <-e.manual:
		e.manual = make(chan struct{})
	default: // already paused
	}
}

// Resume lets held requests go.
func (e *Engine) Resume() {
	e.pauseMu.Lock()
	defer e.pauseMu.Unlock()
	select {
	case <-e.manual:
	default:
		close(e.manual)
	}
}

// Paused reports whether the operator paused the engine.
func (e *Engine) Paused() bool {
	e.pauseMu.RLock()
	defer e.pauseMu.RUnlock()
	select {
	case <-e.manual:
		return false
	default:
		return true
	}
}

// triggerBackoff pauses all workers for d, then resumes them. Concurrent
// callers collapse into a single pause window.
func (e *Engine) triggerBackoff(d time.Duration) {
	e.pauseMu.Lock()
	select {
	case <-e.paused:
		// Not currently paused — open a new pause window.
		e.Backoffs.Add(1)
		gate := make(chan struct{})
		e.paused = gate
		e.pauseMu.Unlock()
		time.AfterFunc(d, func() { close(gate) })
		return
	default:
		// Already paused; let the existing window handle it.
		e.pauseMu.Unlock()
	}
}

func (e *Engine) do(ctx context.Context, r Request) Response {
	if e.cfg.Allow != nil && !e.cfg.Allow(r.URL) {
		e.Blocked.Add(1)
		return Response{Req: r, Err: ErrOutOfScope}
	}
	if e.cfg.DelayMax > 0 {
		d := e.cfg.DelayMin
		if span := e.cfg.DelayMax - e.cfg.DelayMin; span > 0 {
			d += time.Duration(rand.Int63n(int64(span) + 1))
		}
		t := time.NewTimer(d)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return Response{Req: r, Err: ctx.Err()}
		}
	}
	resp := e.once(ctx, r)
	// A connection that was reset or closed mid-exchange is a transport
	// hiccup, not an answer about the path. Retry it once so one dropped
	// connection does not become one silently missed endpoint. Timeouts
	// are not retried: a path that hangs will hang again, and retrying
	// would double the cost of every slow target.
	if resp.Err != nil && ctx.Err() == nil && isDroppedConnection(resp.Err) {
		resp = e.once(ctx, r)
	}
	if resp.Err != nil && ctx.Err() == nil && e.cfg.AutoThrottle && r.Timeout == 0 && isTimeout(resp.Err) {
		e.noteTimeout()
	}
	// 429 means "too fast": the engine settles on the rate the server is
	// accepting (see note429) and retries — up to six times, since with
	// the rate lowered a retry is expected to succeed rather than burst
	// into the limit again. 503 gets one retry: it can be a path's genuine
	// answer, and each retry pauses the whole scan.
	for attempt := 0; e.cfg.RetryOn429 && ctx.Err() == nil; attempt++ {
		if !(resp.Status == 429 && attempt < 6) && !(resp.Status == 503 && attempt < 1) {
			break
		}
		d := retryAfter(resp.Header, 2*time.Second)
		if resp.Status == 429 {
			e.note429(d)
		} else {
			e.triggerBackoff(d)
		}
		e.waitIfPaused(ctx)
		resp = e.once(ctx, r)
	}
	if resp.Err == nil && resp.Status != 429 {
		e.noteOK()
	}
	return resp
}

// noteOK records a successful answer and, once 429s have stopped for a
// while, raises an automatically lowered rate by 10% — probing back up
// towards what the server allows instead of staying slow for good.
func (e *Engine) noteOK() {
	e.okMu.Lock()
	now := time.Now()
	e.okTimes = append(e.okTimes, now)
	if len(e.okTimes) > 4096 || (len(e.okTimes) > 64 && now.Sub(e.okTimes[0]) > 2*time.Second) {
		e.okTimes = trimBefore(e.okTimes, now.Add(-time.Second))
	}
	raise := e.rlLimited && now.Sub(e.last429) > 5*time.Second && now.Sub(e.lastRaise) > 5*time.Second
	if raise {
		e.lastRaise = now
	}
	e.okMu.Unlock()
	if !raise {
		return
	}
	if l := e.rate.Load(); l != nil {
		cur := l.perSec()
		next := cur + max(1, cur/10)
		if c := int(e.ceiling.Load()); c > 0 && next > c {
			next = c
		}
		l.setRate(next)
	}
}

// trimBefore drops the timestamps older than cutoff (times are in order).
func trimBefore(ts []time.Time, cutoff time.Time) []time.Time {
	i := 0
	for i < len(ts) && ts[i].Before(cutoff) {
		i++
	}
	return append(ts[:0], ts[i:]...)
}

// note429 reacts to a rate-limit answer. The first 429 sets the request
// rate to 90% of the answers that succeeded in the trailing second — the
// server's real limit — instead of pausing and bursting again, which wastes
// a request per 429 and keeps tripping the limit. A later 429 while the
// rate is already lowered cuts it by another 20%. The rate is never raised
// here and never set above a -rate the operator chose; every 429 also
// honours Retry-After with a pause.
func (e *Engine) note429(pause time.Duration) {
	e.okMu.Lock()
	now := time.Now()
	fresh := now.Sub(e.last429) > time.Second
	e.last429 = now
	e.okTimes = trimBefore(e.okTimes, now.Add(-time.Second))
	trailing := len(e.okTimes)
	limited := e.rlLimited
	e.okMu.Unlock()
	e.triggerBackoff(pause)
	if !fresh {
		return
	}
	cur := 0
	if l := e.rate.Load(); l != nil {
		cur = l.perSec()
	}
	var target int
	switch {
	case limited && cur > 0:
		target = cur * 8 / 10
	case trailing > 0:
		target = trailing * 9 / 10
	default:
		target = max(cur, 2) / 2
	}
	target = max(target, 1)
	if cur > 0 && target >= cur {
		return
	}
	if l := e.rate.Load(); l != nil {
		l.setRate(target)
	} else {
		e.rate.Store(newLimiter(target))
	}
	e.okMu.Lock()
	e.rlLimited = true
	e.lastRaise = now
	e.okMu.Unlock()
	e.Throttles.Add(1)
	e.RateLimitSlowdowns.Add(1)
	if e.cfg.OnRateLimit != nil {
		e.cfg.OnRateLimit(target)
	}
}

const (
	throttleWindow   = 15 * time.Second // timeouts are counted over this window
	throttleTimeouts = 5                // this many in the window triggers a slowdown
	throttlePause    = 5 * time.Second  // all workers pause this long on a slowdown
)

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// noteTimeout records a request timeout and, when they come in a burst,
// halves the request rate and pauses every worker briefly. The rate it
// halves is the configured one, or — when none was set — the rate the scan
// has actually been achieving since the last slowdown.
func (e *Engine) noteTimeout() {
	e.thrMu.Lock()
	now := time.Now()
	keep := e.timeoutTimes[:0]
	for _, t := range e.timeoutTimes {
		if now.Sub(t) <= throttleWindow {
			keep = append(keep, t)
		}
	}
	e.timeoutTimes = append(keep, now)
	n := len(e.timeoutTimes)
	if n < throttleTimeouts || now.Sub(e.lastThrottle) < throttleWindow {
		e.thrMu.Unlock()
		return
	}
	next := e.halveRateLocked(now)
	e.TimeoutSlowdowns.Add(1)
	e.timeoutTimes = nil
	e.thrMu.Unlock()

	e.triggerBackoff(throttlePause)
	if e.cfg.OnThrottle != nil {
		e.cfg.OnThrottle(next, n)
	}
}

// halveRateLocked halves the request rate (the configured one, or the rate
// actually achieved since the last slowdown when none was set) and returns
// the new rate. thrMu must be held.
func (e *Engine) halveRateLocked(now time.Time) int {
	current := 0
	if l := e.rate.Load(); l != nil {
		current = l.perSec()
	} else if el := now.Sub(e.winStart).Seconds(); el > 0 {
		current = int(float64(e.Sent.Load()-e.winSent) / el)
	}
	next := current / 2
	if next < 1 {
		next = 1
	}
	if l := e.rate.Load(); l != nil {
		l.setRate(next)
	} else {
		e.rate.Store(newLimiter(next))
	}
	e.lastThrottle = now
	e.winStart, e.winSent = now, e.Sent.Load()
	e.Throttles.Add(1)
	return next
}

// SlowDown halves the request rate and pauses every worker for pause. It is
// for callers that recognise trouble the engine cannot see on its own, such
// as a firewall answering every path with the same block page. It returns
// the new rate in requests per second.
func (e *Engine) SlowDown(pause time.Duration) int {
	e.thrMu.Lock()
	next := e.halveRateLocked(time.Now())
	e.BlockSlowdowns.Add(1)
	e.thrMu.Unlock()
	if pause > 0 {
		e.triggerBackoff(pause)
	}
	return next
}

// RatePerSec returns the current request-rate limit, 0 when unlimited.
func (e *Engine) RatePerSec() int {
	if l := e.rate.Load(); l != nil {
		return l.perSec()
	}
	return 0
}

// SetRate changes the request rate while a scan runs (the interactive
// console's live -rate): perSec requests a second across all workers, or 0
// for no limit. The new rate becomes the operator's ceiling — automatic
// slowdowns (timeouts, 429s) may still lower it, and recovery never raises
// it above this value. It applies from the next request.
func (e *Engine) SetRate(perSec int) {
	e.thrMu.Lock()
	defer e.thrMu.Unlock()
	e.ceiling.Store(int64(perSec))
	e.okMu.Lock()
	e.rlLimited = false
	e.okMu.Unlock()
	if perSec <= 0 {
		e.rate.Store(nil)
		return
	}
	if l := e.rate.Load(); l != nil {
		l.setRate(perSec)
		return
	}
	e.rate.Store(newLimiter(perSec))
}

// isDroppedConnection reports whether err is a connection that was reset,
// refused mid-scan or closed before a full response arrived — as opposed to
// a timeout, a TLS failure or a malformed URL.
func isDroppedConnection(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "connection reset") || strings.Contains(msg, "server closed idle connection") ||
		strings.Contains(msg, "unexpected EOF") || strings.HasSuffix(msg, ": EOF")
}

func (e *Engine) once(ctx context.Context, r Request) Response {
	method := r.Method
	if method == "" {
		method = http.MethodGet
	}
	var bodyReader io.Reader
	if len(r.Body) > 0 {
		// bytes.Reader, not a home-made reader: it advances as it is read,
		// and net/http recognises it and sends a Content-Length. The earlier
		// reader had a value receiver, never advanced, and so streamed the
		// same bytes forever — every POST hung until its timeout (the
		// "requests timed out" seen during GraphQL probing on real sites).
		bodyReader = bytes.NewReader(r.Body)
	}
	if r.Timeout > 0 && r.Timeout < e.cfg.Timeout {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.Timeout)
		defer cancel()
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, r.URL, bodyReader)
	if err != nil {
		return Response{Req: r, Err: err}
	}
	if r.HostOverride != "" {
		httpReq.Host = r.HostOverride
	}
	// Rate gate goes here — immediately before the actual network call, and
	// inside once() rather than do() — so a post-backoff retry also counts
	// against the ceiling, and a request held by the limiter isn't counted
	// as Sent until it truly fires.
	if l := e.rate.Load(); l != nil {
		l.wait(ctx)
		if ctx.Err() != nil {
			return Response{Req: r, Err: ctx.Err()}
		}
	}
	// The operator may have paused while this request waited for its rate
	// slot: hold it here too, so a pause stops requests at once rather than
	// after every worker's queued one has gone out.
	if !e.waitManual(ctx) {
		return Response{Req: r, Err: ctx.Err()}
	}
	// Headers are set only now, after the waits: a request held by a pause
	// while the credentials were renewed goes out with the new ones. The
	// generation is read first, so a response is never credited with
	// credentials newer than those it was sent with.
	gen := e.credGen.Load()
	httpReq.Header.Set("User-Agent", e.cfg.UserAgent)
	defaults := e.cfg.DefaultHeaders
	if h := e.headers.Load(); h != nil {
		defaults = *h
	}
	for k, v := range defaults { // lowest precedence
		httpReq.Header.Set(k, v)
	}
	for k, v := range r.Header { // per-request overrides defaults
		httpReq.Header.Set(k, v)
	}
	start := time.Now()
	hr, err := e.client.Do(httpReq)
	e.Sent.Add(1)
	if err != nil {
		return Response{Req: r, Err: err, Duration: time.Since(start)}
	}
	defer hr.Body.Close()
	// Read one byte beyond the limit so we can tell "body was exactly
	// MaxBodyBytes long" apart from "body was truncated" — io.LimitReader
	// alone can't distinguish those, and silently truncating a large
	// OpenAPI/GraphQL spec produces invalid JSON with no indication of why.
	limit := e.cfg.MaxBodyBytes
	if r.MaxBody > limit {
		limit = r.MaxBody
	}
	raw, readErr := io.ReadAll(io.LimitReader(hr.Body, limit+1))
	// readErr is nil for the intentional case (hitting our own
	// MaxBodyBytes cap — io.LimitReader just signals a clean EOF there,
	// handled below via `truncated`). A NON-nil readErr means the read
	// genuinely failed partway through: the connection stalled past the
	// client timeout, was reset, chunked encoding was cut off mid-stream,
	// etc. An earlier version discarded this error entirely, so a
	// response that failed to fully arrive looked identical to a
	// complete, successful one — confirmed directly: a target that sends
	// a partial body and then stalls past the timeout came back as a
	// normal 200 with no error, carrying only the bytes that happened to
	// arrive before the stall. Treating that as a real request error
	// (like any other failed fetch) is what makes Classify correctly
	// treat it as uninteresting instead of analyzing truncated-by-failure
	// content as if it were a genuine, complete response.
	if readErr != nil {
		return Response{Req: r, Err: readErr, Duration: time.Since(start)}
	}
	truncated := int64(len(raw)) > limit
	body := raw
	if truncated {
		body = raw[:limit]
	}
	resp := Response{
		Req:       r,
		Status:    hr.StatusCode,
		Header:    hr.Header,
		Body:      body,
		Length:    len(body),
		Words:     countWords(body),
		Lines:     countLines(body),
		Duration:  time.Since(start),
		Truncated: truncated,
		CredGen:   gen,
	}
	if loc := hr.Header.Get("Location"); loc != "" {
		resp.RedirectTo = loc
	}
	return resp
}

// retryAfter parses the Retry-After header, which per RFC 7231/9110 may be
// EITHER a delay in seconds OR an HTTP-date. The earlier version only
// handled the seconds form and silently fell back to a fixed 2s wait for
// any server using the date form, under-respecting an explicit "wait until
// <time>" instruction from the target.
func retryAfter(h http.Header, fallback time.Duration) time.Duration {
	v := h.Get("Retry-After")
	if v == "" {
		return fallback
	}
	// A successfully parsed "0" legitimately means "retry immediately" —
	// treat any non-negative parse as authoritative rather than requiring
	// secs > 0, which would wrongly discard that value and fall back to a
	// needless default wait.
	if secs, err := time.ParseDuration(v + "s"); err == nil {
		if secs < 0 {
			secs = 0
		}
		return secs
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
		return 0
	}
	return fallback
}

func countWords(b []byte) int {
	n, inWord := 0, false
	for _, c := range b {
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			inWord = false
		} else if !inWord {
			inWord = true
			n++
		}
	}
	return n
}

func countLines(b []byte) int {
	if len(b) == 0 {
		return 0
	}
	n := 1
	for _, c := range b {
		if c == '\n' {
			n++
		}
	}
	return n
}
