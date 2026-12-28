package discover

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/securewithharshitrajput/hellhound/internal/engine"
)

// expiringApp: a site behind a session cookie. "sid=first" stops working
// after `budget` requests (the session expires); "sid=renewed" always
// works. Logged out, every page redirects to the login page, which echoes
// the path, so each redirect differs from the logged-in not-found answer.
type expiringApp struct {
	budget int64
	used   atomic.Int64
	// protected answers 401 even when logged in (a real API that needs a
	// different credential): genuine findings, not an expiry.
	protected map[string]bool
	// blip: requests number blipFrom.. blipFrom+blipN-1 are answered as
	// if logged out, once (a token rotating under load).
	blipFrom, blipN int64
	served          atomic.Int64
}

var appPages = map[string]string{
	"/w0005": `{"page":"dashboard","widgets":[1,2,3]}`,
	"/w0120": `{"page":"billing","invoices":12}`,
	"/w0310": `{"page":"admin","users":["alice","bob"]}`,
}

func (a *expiringApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sid := ""
	if c, err := r.Cookie("sid"); err == nil {
		sid = c.Value
	}
	ok := sid == "renewed" || (sid == "first" && a.used.Add(1) <= a.budget)
	if n := a.served.Add(1); a.blipN > 0 && n >= a.blipFrom && n < a.blipFrom+a.blipN && r.URL.Path != "/account" {
		ok = false
	}
	if r.URL.Path == "/login" {
		fmt.Fprint(w, `<html><form><input name=u><input type="password" name=p></form></html>`)
		return
	}
	if !ok {
		http.Redirect(w, r, "/login?next="+r.URL.Path, http.StatusFound)
		return
	}
	switch {
	case r.URL.Path == "/account":
		fmt.Fprint(w, `{"user":"alice"}`)
	case a.protected[r.URL.Path]:
		w.WriteHeader(401)
		fmt.Fprintf(w, `{"error":"api key required for %s"}`, r.URL.Path)
	case appPages[r.URL.Path] != "":
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, appPages[r.URL.Path])
	default:
		w.WriteHeader(404)
		fmt.Fprint(w, "not found")
	}
}

func cookieEngine(sid string) *engine.Engine {
	cfg := engine.DefaultConfig()
	cfg.Concurrency = 8
	cfg.DefaultHeaders = map[string]string{"Cookie": "sid=" + sid}
	return engine.New(cfg)
}

func loginRedirects(rs []Result) int {
	n := 0
	for _, r := range rs {
		if strings.Contains(r.RedirectTo, "/login") {
			n++
		}
	}
	return n
}

func guardFor(t *testing.T, eng *engine.Engine, base string, onExpired func(context.Context, Expiry) bool) *SessionGuard {
	start := eng.Do(context.Background(), engine.Request{Method: "GET", URL: base + "/account"})
	if start.Status != 200 {
		t.Fatalf("not logged in at the start: %d", start.Status)
	}
	return &SessionGuard{CheckURL: base + "/account", Start: start, OnExpired: onExpired}
}

// Without the guard, an expired session does not flood the results (the
// drift check drops a mass of identical-looking redirects), but every page
// behind the expiry point is silently missed and the scan looks complete:
// the problem the guard solves.
func TestSessionExpiryWithoutGuardMissesPagesSilently(t *testing.T) {
	app := &expiringApp{budget: 150}
	srv := httptest.NewServer(app)
	defer srv.Close()
	d := New(cookieEngine("first"), Options{BaseURL: srv.URL, Wordlist: manyWords(400), CalibrationN: 6})
	rs, _ := d.Run(context.Background(), "/")
	found := fmt.Sprint(foundPaths(srv.URL, rs))
	if strings.Contains(found, "/w0310") || d.SessionExpired() {
		t.Fatalf("expected the unguarded scan to miss /w0310 without noticing: %s", found)
	}
}

// The operator does not renew: the scan stops with no login redirect in
// the results, saves where it got to, and a resumed scan with a renewed
// session finds everything — including the pages answered while expired.
func TestSessionExpiryStopsCleanlyAndResumes(t *testing.T) {
	app := &expiringApp{budget: 150}
	srv := httptest.NewServer(app)
	defer srv.Close()
	eng := cookieEngine("first")
	var calls atomic.Int64
	var got Expiry
	g := guardFor(t, eng, srv.URL, func(_ context.Context, e Expiry) bool { calls.Add(1); got = e; return false })
	var saved []byte
	words := manyWords(400)
	d := New(eng, Options{BaseURL: srv.URL, Wordlist: words, CalibrationN: 6, Session: g, CheckpointEvery: time.Nanosecond,
		OnCheckpoint: func(cp Checkpoint) { saved, _ = json.Marshal(cp) }})
	rs, _ := d.Run(context.Background(), "/")
	if !d.SessionExpired() || calls.Load() != 1 {
		t.Fatalf("expired=%v, OnExpired called %d time(s)", d.SessionExpired(), calls.Load())
	}
	if n := loginRedirects(rs); n != 0 {
		t.Errorf("%d login redirect(s) reported after the session expired", n)
	}
	if !strings.Contains(got.Example, "302 /login") || !strings.Contains(got.Check, "/account → 302") || got.Held < sessionStreak {
		t.Errorf("expiry: %+v", got)
	}
	var cp Checkpoint
	if err := json.Unmarshal(saved, &cp); err != nil || cp.Partial == nil {
		t.Fatalf("no partial checkpoint: %v %s", err, saved)
	}
	if cp.Partial.Done > 160 {
		t.Errorf("the done mark (%d) passed candidates answered after the expiry", cp.Partial.Done)
	}
	resumed, _ := New(cookieEngine("renewed"), Options{BaseURL: srv.URL, Wordlist: words, CalibrationN: 6, Resume: &cp,
		Session: guardFor(t, cookieEngine("renewed"), srv.URL, nil)}).Run(context.Background(), "/")
	found := foundPaths(srv.URL, resumed)
	if fmt.Sprint(found) != "[/w0005 /w0120 /w0310]" || loginRedirects(resumed) != 0 {
		t.Errorf("resumed scan found %v (%d login redirects)", found, loginRedirects(resumed))
	}
}

// The operator renews the session mid-scan: the scan continues, re-sends
// what was answered while expired, and ends complete and clean.
func TestSessionExpiryRenewedMidScan(t *testing.T) {
	app := &expiringApp{budget: 150}
	srv := httptest.NewServer(app)
	defer srv.Close()
	eng := cookieEngine("first")
	var once sync.Once
	g := guardFor(t, eng, srv.URL, func(context.Context, Expiry) bool {
		// The operator takes a while: meanwhile the workers keep sending
		// with the expired cookie, and those answers queue up behind this
		// one. Every one of them must be sent again, none reported.
		time.Sleep(150 * time.Millisecond)
		once.Do(func() { eng.SetHeaders(map[string]string{"Cookie": "sid=renewed"}) })
		return true
	})
	d := New(eng, Options{BaseURL: srv.URL, Wordlist: manyWords(400), CalibrationN: 6, Session: g})
	rs, _ := d.Run(context.Background(), "/")
	if exp, _ := d.SessionStats(); exp != 1 || d.SessionExpired() {
		t.Errorf("expiries %d, stopped %v", exp, d.SessionExpired())
	}
	if found := foundPaths(srv.URL, rs); fmt.Sprint(found) != "[/w0005 /w0120 /w0310]" || loginRedirects(rs) != 0 {
		t.Errorf("found %v with %d login redirect(s)", found, loginRedirects(rs))
	}
}

// A run of genuine 401s while the session is fine is a false alarm: they
// are reported, and the scan goes on without asking anyone.
func TestSessionGuardFalseAlarm(t *testing.T) {
	prot := map[string]bool{}
	for i := 200; i < 220; i++ {
		prot[fmt.Sprintf("/w%04d", i)] = true
	}
	app := &expiringApp{budget: 1 << 30, protected: prot}
	srv := httptest.NewServer(app)
	defer srv.Close()
	eng := cookieEngine("first")
	g := guardFor(t, eng, srv.URL, func(context.Context, Expiry) bool { t.Error("not an expiry"); return false })
	d := New(eng, Options{BaseURL: srv.URL, Wordlist: manyWords(400), CalibrationN: 6, Session: g})
	rs, _ := d.Run(context.Background(), "/")
	n401 := 0
	for _, r := range rs {
		if r.Status == 401 {
			n401++
		}
	}
	if _, alarms := d.SessionStats(); alarms < 1 || n401 != 20 {
		t.Errorf("false alarms %d, 401 findings %d (want 20)", alarms, n401)
	}
}

func TestLooksUnauthenticated(t *testing.T) {
	for _, c := range []struct {
		r    engine.Response
		want bool
	}{
		{engine.Response{Status: 401}, true},
		{engine.Response{Status: 403}, true},
		{engine.Response{Status: 302, RedirectTo: "/login?next=/x"}, true},
		{engine.Response{Status: 302, RedirectTo: "https://idp.example.com/sso/saml"}, true},
		{engine.Response{Status: 301, RedirectTo: "/admin/"}, false},
		{engine.Response{Status: 200, Body: []byte(`<form><input type="password"></form>`)}, true},
		{engine.Response{Status: 200, Body: []byte(`{"ok":1}`)}, false},
		{engine.Response{Status: 404}, false},
	} {
		if got := LooksUnauthenticated(c.r, nil); got != c.want {
			t.Errorf("%d %q: %v", c.r.Status, c.r.RedirectTo, got)
		}
	}
}

// A short burst of logged-out answers while the session is fine (a token
// rotating under load): asked again, those paths answer normally, so no
// login redirect is reported and nothing is missed.
func TestSessionGuardSurvivesABlip(t *testing.T) {
	app := &expiringApp{budget: 1 << 30, blipFrom: 120, blipN: 14}
	srv := httptest.NewServer(app)
	defer srv.Close()
	eng := cookieEngine("first")
	g := guardFor(t, eng, srv.URL, func(context.Context, Expiry) bool { t.Error("not an expiry"); return false })
	d := New(eng, Options{BaseURL: srv.URL, Wordlist: manyWords(400), CalibrationN: 6, Session: g})
	rs, _ := d.Run(context.Background(), "/")
	if found := foundPaths(srv.URL, rs); fmt.Sprint(found) != "[/w0005 /w0120 /w0310]" || loginRedirects(rs) != 0 {
		t.Errorf("found %v with %d login redirect(s)", found, loginRedirects(rs))
	}
	if _, alarms := d.SessionStats(); alarms < 1 {
		t.Error("the blip should have been checked")
	}
}
