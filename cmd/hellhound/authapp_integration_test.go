package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/securewithharshitrajput/hellhound/testsites"
)

// buildBinary compiles hellhound once for the CLI tests.
func buildBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "hellhound")
	out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput()
	if err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

// The authenticated-scan workflow end to end, as an operator meets it:
// the session is revoked mid-scan; hellhound stops (exit 3) without
// reporting a single login redirect and keeps its progress; the operator
// renews the credentials in the profile and runs the same command again,
// which finishes the scan with every page behind the login.
func TestAuthAppExpiryStopRenewResume(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := buildBinary(t)
	app := testsites.NewAuthApp(0, 0, 600)
	srv := httptest.NewServer(app)
	defer srv.Close()
	dir := t.TempDir()

	var words []string
	for w := range testsites.AuthAppTruth {
		if !strings.Contains(w[1:], "/") {
			words = append(words, w[1:])
		}
	}
	words = append(words, "users", "keys", "logout")
	for i := 0; i < 1500; i++ {
		words = append(words, fmt.Sprintf("filler%04d", i))
	}
	sort.Strings(words) // the session ends among the fillers, after the real pages
	wl := filepath.Join(dir, "words.txt")
	os.WriteFile(wl, []byte(strings.Join(words, "\n")+"\n"), 0o644)
	profile := filepath.Join(dir, "auth.conf")
	writeProfile := func(sid string) {
		os.WriteFile(profile, []byte("[ops]\ncookie = sid="+sid+"\ncheck = /account\n"), 0o600)
	}
	writeProfile(testsites.AuthStartCookie)
	state := filepath.Join(dir, "state.json")
	scan := func(report string) (int, string) {
		cmd := exec.Command(bin, "-u", srv.URL, "-w", wl, "-auth-profile", profile, "-resume", state,
			"-json", report, "-no-banner", "-no-progress", "-no-color", "-no-security", "-c", "10")
		out, _ := cmd.CombinedOutput()
		return cmd.ProcessState.ExitCode(), string(out)
	}
	findings := func(report string) []string {
		var doc struct {
			Clusters []struct {
				Representative struct {
					URL    string
					Status int
				} `json:"representative"`
				Members []struct{ URL string } `json:"members"`
			} `json:"clusters"`
		}
		b, _ := os.ReadFile(report)
		json.Unmarshal(b, &doc)
		var out []string
		for _, c := range doc.Clusters {
			out = append(out, strings.TrimPrefix(c.Representative.URL, srv.URL))
			for _, m := range c.Members {
				out = append(out, strings.TrimPrefix(m.URL, srv.URL))
			}
		}
		sort.Strings(out)
		return out
	}

	code, out := scan(filepath.Join(dir, "r1.json"))
	if code != 3 || !strings.Contains(out, "SESSION EXPIRED") || !strings.Contains(out, "progress is saved") {
		t.Fatalf("first run: exit %d\n%s", code, out)
	}
	if !strings.Contains(out, "left out 1 logout-like word") {
		t.Errorf("the logout word must be left out:\n%s", out)
	}
	for _, f := range findings(filepath.Join(dir, "r1.json")) {
		if strings.Contains(f, "filler") {
			t.Errorf("login redirect reported as a finding: %s", f)
		}
	}
	if strings.Contains(out, testsites.AuthStartCookie) {
		t.Errorf("a credential value was printed:\n%s", out)
	}

	resp, err := http.Get(srv.URL + "/__reissue")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	writeProfile(strings.TrimSpace(string(b)))

	code, out = scan(filepath.Join(dir, "r2.json"))
	if code != 0 || !strings.Contains(out, "resuming from") {
		t.Fatalf("resumed run: exit %d\n%s", code, out)
	}
	got := strings.Join(findings(filepath.Join(dir, "r2.json")), " ")
	for _, want := range []string{"/account", "/admin", "/api", "/billing", "/dashboard", "/export", "/members", "/reports", "/settings"} {
		if !strings.Contains(got+" ", want+" ") && !strings.Contains(got, want+"/") {
			t.Errorf("%s missing after resume: %s", want, got)
		}
	}
	if strings.Contains(got, "filler") || strings.Contains(got, "logout") {
		t.Errorf("wrong findings after resume: %s", got)
	}
	if app.Logouts() != 0 {
		t.Errorf("the scan logged itself out %d time(s)", app.Logouts())
	}
}
