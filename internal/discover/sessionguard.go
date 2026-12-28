package discover

import (
	"bytes"
	"context"
	"fmt"

	"github.com/securewithharshitrajput/hellhound/internal/analyze"
	"github.com/securewithharshitrajput/hellhound/internal/auth"
	"github.com/securewithharshitrajput/hellhound/internal/engine"
)

// Session-expiry drift. An authenticated scan can outlive its session: the
// token expires, and from then on every guess answers 401/403 or redirects
// to the login page. Those answers differ from the logged-in not-found
// baseline, so calibration would report every one of them as a finding —
// and the paths behind the login would go untested.
//
// Like the block detector, the guard watches for the shift and confirms it
// before acting: a run of would-be findings that look unauthenticated is
// held back (neither reported nor marked done), and one request to the
// profile's check page tells an expired session from a directory that
// really answers 401. If the session is gone, the operator renews it (the
// scan sends the held requests again) or the scan stops cleanly, leaving
// the held candidates unanswered so -resume tests them again.

// SessionGuard configures expiry detection for an authenticated scan.
type SessionGuard struct {
	// CheckURL is a page only a logged-in user sees (absolute URL).
	CheckURL string
	// Start is CheckURL's answer at the start of the scan, logged in.
	Start engine.Response
	// LoginPaths are a profile's extra login paths.
	LoginPaths []string
	// OnExpired is called (from the scan) once expiry is confirmed. It
	// returns true when the session was renewed and the scan continues,
	// false to stop the scan.
	OnExpired func(ctx context.Context, e Expiry) bool
}

// Expiry describes a confirmed session expiry.
type Expiry struct {
	Dir     string
	Held    int    // responses held back, to be tested again
	Example string // one of them: "GET /admin/x → 302 /login?next=..."
	Check   string // the check page's answer now
}

// sessionStreak is how many unauthenticated-looking would-be findings in a
// row make the guard check the session.
const sessionStreak = 6

// maxReask bounds how many held answers are asked again when they are
// released: past it they are taken as they are.
const maxReask = 64

// LooksUnauthenticated reports whether a response is what a server sends a
// visitor who is not logged in: 401/407, 403, a redirect to a login or SSO
// page, or a page with a password field.
func LooksUnauthenticated(r engine.Response, loginPaths []string) bool {
	if r.Err != nil {
		return false
	}
	switch {
	case r.Status == 401 || r.Status == 407 || r.Status == 403:
		return true
	case r.Status >= 300 && r.Status < 400:
		return r.RedirectTo != "" && auth.IsLoginURL(r.RedirectTo, loginPaths)
	case r.Status == 200:
		return bytes.Contains(bytes.ToLower(r.Body), []byte(`type="password"`)) || bytes.Contains(bytes.ToLower(r.Body), []byte(`type=password`))
	}
	return false
}

// guardState is the guard's progress through a scan.
type guardState struct {
	threshold int // streak length that triggers a check (raised after a false alarm)
	// renewedGen is the engine's credentials generation after the last
	// renewal: an answer sent with an older one is sent again.
	renewedGen uint64
	stopped    bool
	expiries   int
	alarms     int
}

type heldResp struct {
	resp   engine.Response
	v      analyze.Verdict
	forced bool
}

type expiryAction int

const (
	expiryFalseAlarm expiryAction = iota
	expiryRenewed
	expiryStop
)

// confirmExpiry asks the check page whether the session is still valid,
// and the operator what to do if it is not.
func (d *Discoverer) confirmExpiry(ctx context.Context, dir string, held []heldResp) expiryAction {
	g := d.opts.Session
	check := d.eng.Do(ctx, engine.Request{Method: "GET", URL: g.CheckURL})
	if ctx.Err() != nil {
		return expiryStop
	}
	if !LooksUnauthenticated(check, g.LoginPaths) || LooksUnauthenticated(g.Start, g.LoginPaths) {
		d.sg.alarms++
		return expiryFalseAlarm
	}
	d.sg.expiries++
	ex := held[0].resp
	e := Expiry{Dir: dir, Held: len(held), Example: describeAnswer(ex), Check: describeAnswer(check)}
	if g.OnExpired != nil && g.OnExpired(ctx, e) {
		return expiryRenewed
	}
	return expiryStop
}

func describeAnswer(r engine.Response) string {
	s := fmt.Sprintf("GET %s → %d", r.Req.URL, r.Status)
	if r.RedirectTo != "" {
		s += " " + r.RedirectTo
	}
	return s
}

// SessionExpired reports whether the scan stopped because the session
// expired and was not renewed.
func (d *Discoverer) SessionExpired() bool { return d.sg.stopped }

// SessionStats are how many expiries were confirmed and how many
// suspicions turned out to be the site's real answers.
func (d *Discoverer) SessionStats() (expiries, falseAlarms int) { return d.sg.expiries, d.sg.alarms }
