package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type techReport struct {
	Technologies []struct {
		Name       string `json:"name"`
		Version    string `json:"version"`
		Confidence int    `json:"confidence"`
	} `json:"technologies"`
	Security []struct {
		Type, Severity, URL, Evidence string
	} `json:"security_findings"`
	Summary struct {
		Technologies int `json:"technologies"`
	} `json:"summary"`
}

func runJSON(t *testing.T, bin, target string, extra ...string) (techReport, string) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "r.json")
	wl := filepath.Join(t.TempDir(), "w.txt")
	os.WriteFile(wl, []byte("about\ncontact\n"), 0o644)
	args := append([]string{"-u", target, "-w", wl, "-json", out, "-no-banner", "-no-progress", "-no-color", "-depth", "0"}, extra...)
	b, _ := exec.Command(bin, args...).CombinedOutput()
	var rep techReport
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("no report: %v\n%s", err, b)
	}
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	return rep, string(b)
}

// A Spring Boot application behind nginx: detected from its headers and
// its error page, its words added, and its public actuator reported as a
// tech-exposure — while a catch-all app that answers every path with the
// same page gets no such finding.
func TestTechDetectionAndChecks(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := buildBinary(t)
	var askedActuatorEnv bool
	spring := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.25.3")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, "<html><body><h1>Orders</h1></body></html>")
		case "/actuator":
			w.Header().Set("Content-Type", "application/vnd.spring-boot.actuator.v3+json")
			fmt.Fprint(w, `{"_links":{"self":{"href":"/actuator"},"health":{"href":"/actuator/health"}}}`)
		case "/actuator/env":
			askedActuatorEnv = true
			w.WriteHeader(404)
		default:
			w.WriteHeader(404)
			fmt.Fprint(w, "<html><body><h1>Whitelabel Error Page</h1><p>This application has no explicit mapping for /error</p></body></html>")
		}
	}))
	defer spring.Close()
	rep, out := runJSON(t, bin, spring.URL)
	names := map[string]string{}
	for _, d := range rep.Technologies {
		names[d.Name] = d.Version
	}
	if _, ok := names["Spring Boot"]; !ok || names["Nginx"] != "1.25.3" {
		t.Fatalf("technologies: %+v\n%s", rep.Technologies, out)
	}
	if _, ok := names["Java"]; !ok {
		t.Error("Java should be implied by Spring Boot")
	}
	if !strings.Contains(out, "detected technologies: ") || !strings.Contains(out, "Nginx 1.25.3") {
		t.Errorf("text output:\n%s", out)
	}
	if !strings.Contains(out, "tech-specific word(s)") {
		t.Errorf("Spring Boot words should be injected:\n%s", out)
	}
	if !askedActuatorEnv {
		t.Error("the injected Spring words were not fuzzed")
	}
	found := false
	for _, f := range rep.Security {
		if f.Type == "tech-exposure" && strings.HasSuffix(f.URL, "/actuator") && f.Severity == "medium" && strings.HasPrefix(f.Evidence, "Spring Boot: ") {
			found = true
		}
	}
	if !found || rep.Summary.Technologies != len(rep.Technologies) {
		t.Errorf("actuator exposure not reported: %+v", rep.Security)
	}

	shell := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx")
		w.Header().Set("X-Powered-By", "Next.js")
		fmt.Fprint(w, `<html><body><div id="__next"></div><script id="__NEXT_DATA__">{"_links":{}}</script></body></html>`)
	}))
	defer shell.Close()
	rep, out = runJSON(t, bin, shell.URL)
	for _, f := range rep.Security {
		if f.Type == "tech-exposure" {
			t.Errorf("a catch-all page was reported as an exposure: %+v\n%s", f, out)
		}
	}

	rep, out = runJSON(t, bin, spring.URL, "-no-tech")
	if len(rep.Technologies) != 0 || strings.Contains(out, "detected technologies") {
		t.Errorf("-no-tech still detected: %+v", rep.Technologies)
	}

	rules := filepath.Join(t.TempDir(), "extra.json")
	os.WriteFile(rules, []byte(`{"Orders App": {"cats": [], "html": "<h1>Orders</h1>"}}`), 0o644)
	rep, _ = runJSON(t, bin, spring.URL, "-tech-rules", rules)
	ok := false
	for _, d := range rep.Technologies {
		ok = ok || d.Name == "Orders App"
	}
	if !ok {
		t.Errorf("-tech-rules not applied: %+v", rep.Technologies)
	}
	cmd := exec.Command(bin, "-u", spring.URL, "-tech-rules", filepath.Join(t.TempDir(), "nope.json"), "-no-banner")
	b, _ := cmd.CombinedOutput()
	if cmd.ProcessState.ExitCode() == 0 || !strings.Contains(string(b), "-tech-rules") {
		t.Errorf("a missing -tech-rules file must stop the scan with an error (exit %d):\n%s", cmd.ProcessState.ExitCode(), b)
	}
}
