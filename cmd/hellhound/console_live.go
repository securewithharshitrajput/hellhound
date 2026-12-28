package main

import (
	"context"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/securewithharshitrajput/hellhound/internal/discover"
	"github.com/securewithharshitrajput/hellhound/internal/term"
)

// liveConsole runs the interactive console on the process's terminal: it
// puts stdin in cbreak mode, feeds key presses to the state machine and
// writes its answers to stderr. The terminal is restored when the console
// stops, when the scan is interrupted (so a second Ctrl+C, which kills the
// process at once, cannot leave the terminal without echo), and if the
// program panics (Runner.Run defers stop).
type liveConsole struct {
	state *term.State
	done  chan struct{}
	once  sync.Once
}

// interactiveAllowed: a person at a terminal, on both the keyboard side
// and the screen side, and not a pipeline run.
func interactiveAllowed(o *options) bool {
	return !o.noInteractive && !o.silent && term.IsTerminal(os.Stdin) && term.IsTerminal(os.Stderr)
}

func startLiveConsole(ctx context.Context, ctl scanControl, meter *rateMeter, sent func() int64) *liveConsole {
	st, err := term.Cbreak(int(os.Stdin.Fd()))
	if err != nil {
		return nil // not supported here: run without it
	}
	c := &liveConsole{state: st, done: make(chan struct{})}
	sm := newInteractive(ctl, ui.Hold)
	keys := make(chan byte, 16)
	go func() { // blocked in Read until a key; abandoned when hellhound exits
		buf := make([]byte, 1)
		for {
			n, err := os.Stdin.Read(buf)
			if err != nil {
				close(keys)
				return
			}
			if n == 1 {
				keys <- buf[0]
			}
		}
	}()
	go func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		meter.Tick(time.Now(), sent())
		for {
			select {
			case <-c.done:
				return
			case <-ctx.Done():
				c.stop()
				return
			case now := <-tick.C:
				meter.Tick(now, sent())
			case b, ok := <-keys:
				if !ok {
					c.stop()
					return
				}
				if out := sm.Key(b); out != "" {
					ui.Direct(out)
				}
			}
		}
	}()
	ui.Direct(consoleHelp + "\n")
	return c
}

// stop restores the terminal and releases held output; safe to call more
// than once and on a nil console.
func (c *liveConsole) stop() {
	if c == nil {
		return
	}
	c.once.Do(func() {
		close(c.done)
		c.state.Restore()
		ui.Hold(false)
	})
}

// runnerControl is the runner as the console sees it.
type runnerControl struct {
	r     *Runner
	meter *rateMeter
	start time.Time
}

func (c *runnerControl) Pause()          { c.r.eng.Pause() }
func (c *runnerControl) Resume()         { c.r.eng.Resume() }
func (c *runnerControl) Paused() bool    { return c.r.eng.Paused() }
func (c *runnerControl) SetRate(n int)   { c.r.eng.SetRate(n) }
func (c *runnerControl) RatePerSec() int { return c.r.eng.RatePerSec() }
func (c *runnerControl) Stop()           { c.r.stop() }

func (c *runnerControl) Status() scanStatus {
	st := scanStatus{Phase: c.r.Phase(), ReqPerSec: c.meter.Rate(), Sent: c.r.eng.Sent.Load(), Elapsed: time.Since(c.start)}
	if d := c.r.discoverer(); d != nil {
		s := d.Stats()
		st.Dir, st.Findings, st.Suppressed, st.Clusters = s.Dir, s.Hits, s.Suppressed, s.Clusters
	}
	return st
}

func (c *runnerControl) Clusters() []discover.ClusterSummary {
	if d := c.r.discoverer(); d != nil {
		return d.Clusters()
	}
	return nil
}

func (c *runnerControl) Promote(id int) (int, bool) {
	if d := c.r.discoverer(); d != nil {
		return d.Promote(id)
	}
	return 0, false
}

// phaseName holds the runner's current phase for the status key.
type phaseName struct{ v atomic.Value }

func (p *phaseName) set(s string) { p.v.Store(s) }
func (p *phaseName) get() string {
	s, _ := p.v.Load().(string)
	if s == "" {
		return "starting"
	}
	return s
}
