package cdp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// LaunchOptions start a local Chrome/Chromium for DevTools control.
type LaunchOptions struct {
	Path         string        // browser binary
	Args         []string      // extra command-line flags
	StartTimeout time.Duration // how long the browser may take to come up (0: 20s)
	Headful      bool          // show a window (debugging); headless by default
}

// Browser is a running browser and its DevTools connection.
type Browser struct {
	*Conn
	cmd     *exec.Cmd
	profile string
	exited  chan struct{} // closed once the process has been reaped
	release func()        // ends the process-lifetime guard (pdeath_linux.go)
	once    sync.Once
}

// Launch starts the browser with a fresh throw-away profile and a DevTools
// endpoint on 127.0.0.1 at a port the OS picks, and connects to it. The
// browser runs in its own process group, so Close (or ctx ending) stops
// every process it started; on Linux it is also killed if hellhound itself
// dies. The process is always reaped: it never lingers as a zombie.
func Launch(ctx context.Context, o LaunchOptions) (*Browser, error) {
	if o.Path == "" {
		return nil, errors.New("cdp: no browser path")
	}
	sweepStaleProfiles(os.TempDir())
	profile, err := os.MkdirTemp("", profilePrefix)
	if err != nil {
		return nil, err
	}
	args := []string{
		"--remote-debugging-port=0", "--remote-debugging-address=127.0.0.1",
		"--user-data-dir=" + profile,
		"--no-first-run", "--no-default-browser-check", "--disable-extensions",
		"--disable-background-networking", "--disable-sync", "--disable-component-update",
		"--disable-default-apps", "--mute-audio", "--disable-notifications",
		"--disable-breakpad", "--disable-crash-reporter", "--password-store=basic",
		"--use-mock-keychain", "--metrics-recording-only",
	}
	if !o.Headful {
		args = append(args, "--headless=new", "--disable-gpu", "--hide-scrollbars")
	}
	args = append(args, o.Args...)
	args = append(args, "about:blank")

	cmd := exec.Command(o.Path, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, io.Discard, io.Discard
	isolate(cmd)
	b := &Browser{cmd: cmd, profile: profile, exited: make(chan struct{})}
	b.release, err = startGuarded(cmd)
	if err != nil {
		os.RemoveAll(profile)
		return nil, fmt.Errorf("cdp: starting browser: %w", err)
	}
	go func() { cmd.Wait(); close(b.exited) }() // reap

	timeout := o.StartTimeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	sctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	wsURL, err := b.waitEndpoint(sctx)
	if err == nil {
		b.Conn, err = Dial(sctx, wsURL)
	}
	if err != nil {
		b.kill()
		return nil, err
	}
	// Ctrl+C or a deadline on the caller's context stops the browser even
	// if nobody gets to call Close.
	go func() {
		select {
		case <-ctx.Done():
			b.Close()
		case <-b.exited:
		}
	}()
	return b, nil
}

// waitEndpoint reads the DevTools address from the DevToolsActivePort file
// the browser writes into its profile ("<port>\n/devtools/browser/<id>").
func (b *Browser) waitEndpoint(ctx context.Context) (string, error) {
	file := filepath.Join(b.profile, "DevToolsActivePort")
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		if data, err := os.ReadFile(file); err == nil {
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			if len(lines) == 2 {
				if port, err := strconv.Atoi(strings.TrimSpace(lines[0])); err == nil && port > 0 && port < 65536 {
					return fmt.Sprintf("ws://127.0.0.1:%d%s", port, strings.TrimSpace(lines[1])), nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("cdp: browser did not open its DevTools endpoint: %w", ctx.Err())
		case <-b.exited:
			return "", errors.New("cdp: browser exited during start-up")
		case <-tick.C:
		}
	}
}

// kill stops the whole process group, waits for it to be reaped, and
// deletes the profile.
func (b *Browser) kill() {
	b.once.Do(func() {
		killTree(b.cmd)
		select {
		case <-b.exited:
		case <-time.After(10 * time.Second):
		}
		b.release()
		os.RemoveAll(b.profile)
	})
}

// Close asks the browser to quit, then stops whatever is left of it.
func (b *Browser) Close() error {
	if b.Conn != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		b.Conn.Call(ctx, "", "Browser.close", nil, nil)
		cancel()
		select {
		case <-b.exited:
		case <-time.After(2 * time.Second):
		}
		b.Conn.ws.c.Close()
	}
	b.kill()
	return nil
}

// Exited is closed once the browser process has ended and been reaped.
func (b *Browser) Exited() <-chan struct{} { return b.exited }

// Pid is the browser's main process id.
func (b *Browser) Pid() int { return b.cmd.Process.Pid }

// Page is one browser tab, controlled through its own session.
type Page struct {
	b         *Browser
	TargetID  string
	SessionID string
}

// NewPage opens a blank tab and attaches to it.
func (b *Browser) NewPage(ctx context.Context) (*Page, error) {
	var t struct {
		TargetID string `json:"targetId"`
	}
	if err := b.Call(ctx, "", "Target.createTarget", map[string]any{"url": "about:blank"}, &t); err != nil {
		return nil, err
	}
	var s struct {
		SessionID string `json:"sessionId"`
	}
	if err := b.Call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": t.TargetID, "flatten": true}, &s); err != nil {
		b.Call(ctx, "", "Target.closeTarget", map[string]any{"targetId": t.TargetID}, nil)
		return nil, err
	}
	return &Page{b: b, TargetID: t.TargetID, SessionID: s.SessionID}, nil
}

// Call sends a command to this tab.
func (p *Page) Call(ctx context.Context, method string, params, result any) error {
	return p.b.Call(ctx, p.SessionID, method, params, result)
}

// Subscribe receives this tab's events.
func (p *Page) Subscribe(fn func(Event)) func() {
	return p.b.Subscribe(func(e Event) {
		if e.SessionID == p.SessionID {
			fn(e)
		}
	})
}

// Close closes the tab.
func (p *Page) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return p.b.Call(ctx, "", "Target.closeTarget", map[string]any{"targetId": p.TargetID}, nil)
}
