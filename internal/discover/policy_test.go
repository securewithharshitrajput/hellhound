package discover

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
)

func policyTypes(f []SecurityFinding) string {
	var t []string
	for _, x := range f {
		t = append(t, x.Type+":"+x.Severity)
	}
	sort.Strings(t)
	return strings.Join(t, " ")
}

func TestHeaderPolicyWeakSite(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); o != "" {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.Header().Set("X-Frame-Options", "ALLOW-FROM *")
		w.Header().Set("Permissions-Policy", "geolocation=(self), microphone=*, camera=*")
		w.Header().Add("Set-Cookie", "sessionid=abc; Path=/")
		w.Header().Add("Set-Cookie", "theme=dark; Path=/")
		page(w, 200, "home")
	}))
	defer srv.Close()
	got := policyTypes(ScanHeaderPolicy(context.Background(), testEngine(), srv.URL))
	want := "clickjacking:low cookie-flags:low cors:high cors:high missing-csp:info missing-nosniff:info permissions-policy:low"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestHeaderPolicyHardenedSite(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Add("Set-Cookie", "sessionid=abc; Path=/; HttpOnly; SameSite=Lax")
		page(w, 200, "home")
	}))
	defer srv.Close()
	if got := ScanHeaderPolicy(context.Background(), testEngine(), srv.URL); len(got) != 0 {
		t.Errorf("hardened site flagged: %s", policyTypes(got))
	}
}

func TestHSTSOnlyForHTTPS(t *testing.T) {
	h := http.Header{"Content-Security-Policy": {"frame-ancestors 'self'"}, "X-Content-Type-Options": {"nosniff"}}
	if f := classifyPolicy("https://x.example/", h, nil, nil); policyTypes(f) != "missing-hsts:low" {
		t.Errorf("https without HSTS: %s", policyTypes(f))
	}
	if f := classifyPolicy("http://x.example/", h, nil, nil); len(f) != 0 {
		t.Errorf("plain http flagged for HSTS: %s", policyTypes(f))
	}
}
