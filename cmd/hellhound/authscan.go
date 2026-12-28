package main

import (
	"context"
	"net/url"
	"strings"
	"time"

	"github.com/securewithharshitrajput/hellhound/internal/auth"
	"github.com/securewithharshitrajput/hellhound/internal/discover"
	"github.com/securewithharshitrajput/hellhound/internal/engine"
	"github.com/securewithharshitrajput/hellhound/internal/report"
)

// requestHeaders merges a profile's credentials with -H (the command line
// wins). With -session the profile's cookies go into the jar instead.
func (r *Runner) requestHeaders(p *auth.Profile) map[string]string {
	h := map[string]string{}
	if p != nil {
		for k, v := range p.HeaderMap(!r.o.session) {
			h[k] = v
		}
	}
	for k, v := range r.o.headers {
		h[k] = v
	}
	return h
}

// browserHeaders are the headers the -render browser sends: the browser
// has no access to the engine's cookie jar, so cookies go as a header.
func (r *Runner) browserHeaders(p *auth.Profile) map[string]string {
	h := map[string]string{}
	if p != nil {
		for k, v := range p.HeaderMap(true) {
			h[k] = v
		}
	}
	for k, v := range r.o.headers {
		h[k] = v
	}
	return h
}

// authenticated reports whether requests carry credentials, so that links
// and words that would log the scan out are left alone.
func (r *Runner) authenticated() bool {
	if r.o.profile != nil || r.o.session {
		return true
	}
	for k := range r.o.headers {
		if strings.EqualFold(k, "Cookie") || strings.EqualFold(k, "Authorization") {
			return true
		}
	}
	return false
}

// checkLogin requests the profile's check page (or the start page) once,
// to confirm the credentials work and to know what "logged in" looks like.
func (r *Runner) checkLogin() {
	p := r.o.profile
	if p == nil {
		return
	}
	check := r.o.baseURL + "/"
	if p.Check != "" {
		if u, err := url.Parse(r.o.baseURL + "/"); err == nil {
			if cu, err := u.Parse(p.Check); err == nil {
				check = cu.String()
			}
		}
	}
	resp := r.eng.Do(r.ctx, engine.Request{Method: "GET", URL: check})
	if resp.Err != nil {
		return
	}
	if discover.LooksUnauthenticated(resp, p.LoginPaths) {
		where := ""
		if resp.RedirectTo != "" {
			where = " → " + report.Clean(resp.RedirectTo)
		}
		ui.Printf("hellhound: warning: the auth profile does not seem to log in: GET %s answered %d%s — check the credentials (the scan goes on, without session-expiry detection)\n", report.Clean(check), resp.Status, where)
		return
	}
	if p.Check == "" {
		ui.Println("hellhound: tip: add check = <a page only logged-in users see> to the profile for the most reliable session-expiry detection")
	}
	r.loginCheck, r.loginStart = check, resp
}

// dropLogoutWords removes words whose request would end the session.
func (r *Runner) dropLogoutWords() {
	if !r.authenticated() {
		return
	}
	kept := r.words[:0:0]
	n := 0
	for _, w := range r.words {
		if auth.IsLogout(w) {
			n++
			continue
		}
		kept = append(kept, w)
	}
	if n > 0 {
		r.words = kept
		ui.Printf("hellhound: left out %d logout-like word(s) (logout, signout...) so the scan does not end its own session\n", n)
	}
}

// onSessionExpired runs when the scan confirms the session has expired.
// In a terminal with a profile file, the scan pauses until the operator
// renews the credentials in the file; otherwise it stops cleanly.
func (r *Runner) onSessionExpired(ctx context.Context, e discover.Expiry) bool {
	ui.Line("hellhound: SESSION EXPIRED while scanning %s: %s (check page now: %s) — %d answer(s) held back and not reported", report.Clean(e.Dir), report.Clean(e.Example), report.Clean(e.Check), e.Held)
	p := r.o.profile
	if !r.interactive || p == nil || p.Path() == "" {
		hint := "add -resume <file> to continue an expired scan later"
		if r.o.resumeFile != "" {
			hint = "run the same command again to continue (progress is in " + r.o.resumeFile + ")"
		}
		ui.Line("hellhound: stopping directory discovery. Renew the credentials in %s and %s", r.o.authFile, hint)
		return false
	}
	for {
		r.eng.Pause()
		ui.Line("hellhound: scan PAUSED. Put fresh credentials in %s (profile %s), then press p to resume — or q to stop and keep the progress", p.Path(), p.Name)
		for r.eng.Paused() {
			select {
			case <-ctx.Done():
				return false
			case <-time.After(200 * time.Millisecond):
			}
		}
		np, err := p.Reload()
		if err != nil {
			ui.Line("hellhound: could not re-read the profile: %v", err)
			continue
		}
		r.o.profile, p = np, np
		r.eng.SetHeaders(r.requestHeaders(np))
		if r.o.session && len(np.Cookies) > 0 {
			if u, err := url.Parse(r.o.baseURL); err == nil {
				r.eng.SetCookies(u, np.Cookies)
			}
		}
		check := r.eng.Do(ctx, engine.Request{Method: "GET", URL: r.loginCheck})
		if ctx.Err() != nil {
			return false
		}
		if discover.LooksUnauthenticated(check, np.LoginPaths) {
			ui.Line("hellhound: still not logged in with the renewed profile (%s answered %d)", report.Clean(r.loginCheck), check.Status)
			continue
		}
		ui.Line("hellhound: session renewed — re-testing the held answers and continuing")
		return true
	}
}
