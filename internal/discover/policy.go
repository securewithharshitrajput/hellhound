package discover

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/securewithharshitrajput/hellhound/internal/engine"
)

// corsProbeOrigin is an origin no real site trusts. It is sent only as a
// request header; nothing is ever fetched from it.
const corsProbeOrigin = "https://hellhound-cors-check.invalid"

// ScanHeaderPolicy checks the start page's security headers and its CORS
// policy, with two requests: a normal GET, and a GET carrying a foreign
// Origin. Header advice is kept to what changes real risk:
//
//   - CORS that reflects any Origin and allows credentials: any website can
//     read this site's responses as the logged-in visitor (high)
//   - CORS that reflects any Origin without credentials (low), or trusts
//     "null" with credentials (high: sandboxed iframes send Origin: null)
//   - no clickjacking protection (no X-Frame-Options and no CSP
//     frame-ancestors), or the obsolete X-Frame-Options ALLOW-FROM (low)
//   - HTTPS without Strict-Transport-Security (low)
//   - Permissions-Policy granting camera/microphone/geolocation to every
//     origin with "*" (low)
//   - session-looking cookies without Secure / HttpOnly (low)
//   - no Content-Security-Policy, no X-Content-Type-Options: nosniff (info)
func ScanHeaderPolicy(ctx context.Context, eng *engine.Engine, baseURL string) []SecurityFinding {
	page := strings.TrimRight(baseURL, "/") + "/"
	resps := eng.DoAll(ctx, []engine.Request{
		{Method: "GET", URL: page},
		{Method: "GET", URL: page, Header: map[string]string{"Origin": corsProbeOrigin}},
		{Method: "GET", URL: page, Header: map[string]string{"Origin": "null"}},
	})
	if len(resps) != 3 || resps[0].Err != nil {
		return nil
	}
	return classifyPolicy(page, resps[0].Header, resps[1].Header, resps[2].Header)
}

func classifyPolicy(page string, h, corsH, nullH http.Header) []SecurityFinding {
	var out []SecurityFinding
	add := func(typ, sev, desc, ev string) {
		out = append(out, SecurityFinding{Type: typ, Severity: sev, URL: page, Description: desc, Evidence: ev})
	}
	if corsH != nil {
		acao, creds := corsH.Get("Access-Control-Allow-Origin"), strings.EqualFold(corsH.Get("Access-Control-Allow-Credentials"), "true")
		if acao == corsProbeOrigin && creds {
			add("cors", "high", "CORS reflects any Origin and allows credentials — any website a logged-in user visits can read this site's responses as that user", "Access-Control-Allow-Origin: "+acao+", Access-Control-Allow-Credentials: true")
		} else if acao == corsProbeOrigin {
			add("cors", "low", "CORS reflects any Origin (without credentials) — public data only, but the policy trusts every website", "Access-Control-Allow-Origin: "+acao)
		}
	}
	if nullH != nil && nullH.Get("Access-Control-Allow-Origin") == "null" && strings.EqualFold(nullH.Get("Access-Control-Allow-Credentials"), "true") {
		add("cors", "high", `CORS trusts Origin "null" with credentials — a sandboxed iframe on any website sends Origin: null and can read responses as the user`, "Access-Control-Allow-Origin: null, Access-Control-Allow-Credentials: true")
	}

	csp := h.Get("Content-Security-Policy")
	xfo := strings.ToUpper(strings.TrimSpace(h.Get("X-Frame-Options")))
	switch {
	case strings.HasPrefix(xfo, "ALLOW-FROM"):
		if !strings.Contains(strings.ToLower(csp), "frame-ancestors") {
			add("clickjacking", "low", "X-Frame-Options ALLOW-FROM is obsolete and ignored by current browsers, so the page can be framed by any site (use CSP frame-ancestors)", "X-Frame-Options: "+h.Get("X-Frame-Options"))
		}
	case xfo == "" && !strings.Contains(strings.ToLower(csp), "frame-ancestors"):
		add("clickjacking", "low", "no X-Frame-Options and no CSP frame-ancestors — any site can load this page in a frame (clickjacking)", "")
	}
	if strings.HasPrefix(strings.ToLower(page), "https://") && h.Get("Strict-Transport-Security") == "" {
		add("missing-hsts", "low", "HTTPS without Strict-Transport-Security — a first visit over plain HTTP can be intercepted and downgraded", "")
	}
	if pp := h.Get("Permissions-Policy"); pp != "" {
		var open []string
		for _, feat := range []string{"camera", "microphone", "geolocation"} {
			if strings.Contains(strings.ReplaceAll(pp, " ", ""), feat+"=*") {
				open = append(open, feat)
			}
		}
		if len(open) > 0 {
			add("permissions-policy", "low", fmt.Sprintf("Permissions-Policy lets every embedded origin request %s", strings.Join(open, ", ")), "Permissions-Policy: "+pp)
		}
	}
	for _, c := range h.Values("Set-Cookie") {
		name, attrs, _ := strings.Cut(c, ";")
		name, _, _ = strings.Cut(name, "=")
		lower := strings.ToLower(attrs)
		if !looksLikeSession(name) {
			continue
		}
		var miss []string
		if strings.HasPrefix(strings.ToLower(page), "https://") && !strings.Contains(lower, "secure") {
			miss = append(miss, "Secure")
		}
		if !strings.Contains(lower, "httponly") {
			miss = append(miss, "HttpOnly")
		}
		if len(miss) > 0 {
			add("cookie-flags", "low", fmt.Sprintf("session cookie %q is set without %s", strings.TrimSpace(name), strings.Join(miss, " and ")), "Set-Cookie: "+strings.TrimSpace(name)+"=…"+attrs)
		}
	}
	if csp == "" {
		add("missing-csp", "info", "no Content-Security-Policy — nothing limits what scripts can run if an XSS bug exists", "")
	}
	if !strings.EqualFold(strings.TrimSpace(h.Get("X-Content-Type-Options")), "nosniff") {
		add("missing-nosniff", "info", "no X-Content-Type-Options: nosniff — browsers may guess content types", "")
	}
	return out
}

// looksLikeSession reports whether a cookie name suggests a session or
// authentication token (where missing flags matter).
func looksLikeSession(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	for _, k := range []string{"sess", "sid", "auth", "token", "jwt", "login", "remember", "connect.sid", "phpsessid", "jsessionid", "asp.net"} {
		if strings.Contains(n, k) {
			return true
		}
	}
	return false
}
