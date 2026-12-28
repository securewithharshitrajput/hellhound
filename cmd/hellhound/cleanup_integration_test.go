package main

import (
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/securewithharshitrajput/hellhound/internal/render"
	"github.com/securewithharshitrajput/hellhound/testsites"
)

// A report file that cannot be written fails the run (exit 1) without
// cutting it short: the other formats are still written, and the browser a
// -render scan started is shut down with its profile removed — not left
// running behind an early exit.
func TestReportFailureStillCleansUp(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary and starts a browser")
	}
	if _, err := render.Find(""); err != nil {
		t.Skip("no Chrome/Chromium installed")
	}
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("needs /dev/full: a file that opens but cannot be written")
	}
	bin := buildBinary(t)
	_, h := testsites.NewSpaDeep()
	srv := httptest.NewServer(h)
	defer srv.Close()

	tmp := t.TempDir() // the browser's profile goes here (TMPDIR)
	out := t.TempDir()
	wl := filepath.Join(out, "w.txt")
	os.WriteFile(wl, []byte("about\n"), 0o644)
	csvPath := filepath.Join(out, "r.csv")
	cmd := exec.Command(bin, "-u", srv.URL, "-w", wl, "-crawl", "-render", "-crawl-depth", "1", "-depth", "0", "-no-banner", "-no-progress", "-no-color",
		"-json", "/dev/full", "-csv", csvPath)
	cmd.Env = append(os.Environ(), "TMPDIR="+tmp)
	b, _ := cmd.CombinedOutput()
	if code := cmd.ProcessState.ExitCode(); code != 1 {
		t.Fatalf("exit %d, want 1\n%s", code, b)
	}
	if !strings.Contains(string(b), "error encoding JSON report") {
		t.Errorf("the failure is not reported:\n%s", b)
	}
	if fi, err := os.Stat(csvPath); err != nil || fi.Size() == 0 {
		t.Errorf("the CSV report was not written after the JSON one failed: %v", err)
	}
	left, _ := filepath.Glob(filepath.Join(tmp, "hellhound-cdp-*"))
	if len(left) != 0 {
		t.Errorf("browser profile(s) left behind: %v", left)
	}
	if ps, err := exec.Command("pgrep", "-f", "--", "--user-data-dir="+tmp).Output(); err == nil && len(ps) > 0 {
		t.Errorf("browser process(es) still running: %s", ps)
	}
}
