package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
)

// A crawled password form (insecure-form over plain HTTP) is a finding that joins the list after the
// Tier-A checks: the "security checks done" count must include it, so it
// matches the [security] list. The scan-phase line must count only the
// requests the scan sent, not the crawl's as well.
func TestSecurityCountAndPhaseSentMatchOutput(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			w.Write([]byte(`<html><body><a href="/login">log in</a></body></html>`))
		case "/login":
			w.Write([]byte(`<html><body><form method="post" action="/login"><input name="user"><input type="password" name="pw"></form></body></html>`))
		default:
			w.WriteHeader(404)
			w.Write([]byte("not found"))
		}
	}))
	defer srv.Close()
	bin := buildBinary(t)
	wl := filepath.Join(t.TempDir(), "w.txt")
	os.WriteFile(wl, []byte("about\ncontact\n"), 0o644)
	b, _ := exec.Command(bin, "-u", srv.URL, "-w", wl, "-crawl", "-depth", "0",
		"-no-banner", "-no-progress", "-no-color").CombinedOutput()
	out := string(b)

	done := regexp.MustCompile(`security checks done in \S+ — (\d+) finding\(s\)`).FindStringSubmatch(out)
	list := regexp.MustCompile(`\[security\] (\d+) finding\(s\):`).FindStringSubmatch(out)
	if done == nil || list == nil {
		t.Fatalf("security lines missing:\n%s", out)
	}
	if done[1] != list[1] {
		t.Errorf("\"security checks done\" says %s finding(s), the list shows %s:\n%s", done[1], list[1], out)
	}
	if !regexp.MustCompile(`insecure-form`).MatchString(out) {
		t.Errorf("crawled password form not reported:\n%s", out)
	}

	sent := regexp.MustCompile(`done in \S+, sent (\d+) requests, (\d+) in the whole run \(`).FindStringSubmatch(out)
	if sent == nil {
		t.Fatalf("scan line does not separate its own requests from the run's:\n%s", out)
	}
	phase, _ := strconv.Atoi(sent[1])
	total, _ := strconv.Atoi(sent[2])
	if phase <= 0 || phase >= total {
		t.Errorf("phase sent %d of %d — want a positive part of the run", phase, total)
	}
}
