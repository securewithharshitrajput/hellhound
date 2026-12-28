//go:build !windows

// These tests check process groups and parent-death signals, which are
// Unix concepts; on Windows the browser is stopped by killing its process.

package cdp

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// findChrome returns a local browser, or skips the test.
func findChrome(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("-short")
	}
	if os.Geteuid() == 0 {
		t.Skip("the browser sandbox does not run as root")
	}
	for _, n := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser"} {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	t.Skip("no local Chrome/Chromium")
	return ""
}

// gone reports whether pid no longer exists, and is not a zombie either.
func gone(pid int) bool {
	if runtime.GOOS == "linux" {
		b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if err != nil {
			return true
		}
		if f := strings.Fields(string(b)); len(f) > 2 && f[2] == "Z" {
			return false // a zombie: exited but never reaped
		}
		return false // still running
	}
	return syscall.Kill(pid, 0) != nil
}

// groupGone reports whether no process of the group pgid is left.
func groupGone(pgid int) bool {
	return syscall.Kill(-pgid, 0) != nil
}

func waitGone(t *testing.T, pid int) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if gone(pid) && groupGone(pid) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Errorf("browser process %d (or its group) is still there", pid)
}

func TestLaunchNavigateEvaluateClose(t *testing.T) {
	path := findChrome(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><script>document.title=["ru","ntime"].join("")</script></body></html>`)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	b, err := Launch(ctx, LaunchOptions{Path: path})
	if err != nil {
		t.Skipf("browser could not start here: %v", err)
	}
	profile := b.profile
	pid := b.Pid()
	p, err := b.NewPage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	loaded := make(chan struct{}, 1)
	unsub := p.Subscribe(func(e Event) {
		if e.Method == "Page.loadEventFired" {
			select {
			case loaded <- struct{}{}:
			default:
			}
		}
	})
	defer unsub()
	if err := p.Call(ctx, "Page.enable", nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := p.Call(ctx, "Page.navigate", map[string]string{"url": srv.URL}, nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-loaded:
	case <-ctx.Done():
		t.Fatal("page never loaded")
	}
	var ev struct {
		Result struct{ Value string } `json:"result"`
	}
	if err := p.Call(ctx, "Runtime.evaluate", map[string]any{"expression": "document.title", "returnByValue": true}, &ev); err != nil || ev.Result.Value != "runtime" {
		t.Errorf("evaluate: %q %v", ev.Result.Value, err)
	}
	p.Close()
	b.Close()
	waitGone(t, pid)
	if _, err := os.Stat(profile); !os.IsNotExist(err) {
		t.Errorf("profile %s left behind", profile)
	}
	b.Close() // twice is harmless
}

// Ending the caller's context (Ctrl+C, a deadline) stops the browser.
func TestLaunchStopsWithContext(t *testing.T) {
	path := findChrome(t)
	ctx, cancel := context.WithCancel(context.Background())
	b, err := Launch(ctx, LaunchOptions{Path: path})
	if err != nil {
		cancel()
		t.Skipf("browser could not start here: %v", err)
	}
	pid := b.Pid()
	cancel()
	waitGone(t, pid)
}

// If hellhound itself is killed (SIGKILL: no cleanup runs), the browser
// still goes: a helper process launches it and is then killed.
func TestBrowserDiesWithParent(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("parent-death signal is Linux-only")
	}
	if os.Getenv("HH_CDP_HELPER") == "1" {
		b, err := Launch(context.Background(), LaunchOptions{Path: os.Getenv("HH_CDP_BROWSER")})
		if err != nil {
			fmt.Println("ERR", err)
			os.Exit(3)
		}
		fmt.Println("PID", b.Pid())
		select {} // wait to be killed
	}
	path := findChrome(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestBrowserDiesWithParent$")
	tmp := t.TempDir() // the killed run's profile stays here, not in the shared temp dir
	cmd.Env = append(os.Environ(), "HH_CDP_HELPER=1", "HH_CDP_BROWSER="+path, "TMPDIR="+tmp)
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(out)
	pid := 0
	for sc.Scan() {
		if f := strings.Fields(sc.Text()); len(f) == 2 && f[0] == "PID" {
			pid, _ = strconv.Atoi(f[1])
			break
		} else if len(f) > 0 && f[0] == "ERR" {
			cmd.Process.Kill()
			cmd.Wait()
			t.Skipf("browser could not start here: %s", sc.Text())
		}
	}
	if pid == 0 {
		t.Fatal("helper did not report a browser pid")
	}
	cmd.Process.Signal(syscall.SIGKILL)
	cmd.Wait()
	// The browser's main process is gone; its own children follow.
	for i := 0; i < 100 && syscall.Kill(pid, 0) == nil; i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if syscall.Kill(pid, 0) == nil {
		syscall.Kill(-pid, syscall.SIGKILL)
		t.Error("browser survived the death of the process that started it")
	}
	// Nobody was left to delete the profile; the next launch sweeps it,
	// because its lock names a browser that no longer exists.
	left, _ := filepath.Glob(filepath.Join(tmp, profilePrefix+"*"))
	if len(left) != 1 {
		t.Fatalf("expected the killed run's profile, found %v", left)
	}
	old := time.Now().Add(-2 * time.Minute)
	os.Chtimes(left[0], old, old)
	if n := sweepStaleProfiles(tmp); n != 1 {
		t.Errorf("the stale profile was not swept (%d removed)", n)
	}
}
