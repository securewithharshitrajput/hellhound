package main

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/securewithharshitrajput/hellhound/internal/analyze"
	"github.com/securewithharshitrajput/hellhound/internal/discover"
	"github.com/securewithharshitrajput/hellhound/internal/report"
)

// The interactive console: while hellhound runs in a terminal, single keys
// steer the scan without restarting it.
//
//	p      pause / resume sending requests
//	+ / -  raise / lower the request rate limit
//	s      status: phase, request rate, findings and suppressed counts
//	c      cluster inspector: what calibration filtered out, a sample
//	       response from any group, and promoting a group back to findings
//	q      stop now and write the partial report (like Ctrl+C)
//	h      this help
//
// interactive is the key-handling state machine. It does no I/O itself:
// each key returns the text to show, and every action goes through
// scanControl, so tests drive it with a fake.

// scanControl is what the console can see and change in a running scan.
type scanControl interface {
	Pause()
	Resume()
	Paused() bool
	SetRate(perSec int)
	RatePerSec() int // 0 = no limit
	Status() scanStatus
	Clusters() []discover.ClusterSummary
	Promote(id int) (int, bool)
	Stop()
}

// scanStatus is the console's status snapshot.
type scanStatus struct {
	Phase      string
	Dir        string
	ReqPerSec  float64 // over the last few seconds
	Sent       int64
	Findings   int64
	Suppressed int64
	Clusters   int
	Elapsed    time.Duration
}

type consoleMode int

const (
	modeNormal consoleMode = iota
	modeInspect
)

type interactive struct {
	ctl     scanControl
	hold    func(on bool) // hold the log while the inspector is open
	mode    consoleMode
	input   []byte // inspector command being typed
	stopped bool
}

func newInteractive(ctl scanControl, hold func(bool)) *interactive {
	if hold == nil {
		hold = func(bool) {}
	}
	return &interactive{ctl: ctl, hold: hold}
}

const consoleHelp = "hellhound: keys: p pause/resume · + / - rate · s status · c clusters · q stop and report · h help"

// Key handles one key press and returns the text to write to the terminal
// ("" for nothing).
func (s *interactive) Key(b byte) string {
	if s.stopped {
		return ""
	}
	if s.mode == modeInspect {
		return s.inspectKey(b)
	}
	switch b {
	case 'p', 'P', ' ':
		if s.ctl.Paused() {
			s.ctl.Resume()
			return "hellhound: resumed\n"
		}
		s.ctl.Pause()
		return "hellhound: paused — requests already sent will finish; press p to resume\n"
	case '+', '=':
		return s.setRate(rateUp(s.ctl.RatePerSec()))
	case '-', '_':
		return s.setRate(rateDown(s.ctl.RatePerSec(), s.ctl.Status().ReqPerSec))
	case 's', 'S':
		return formatStatus(s.ctl.Status(), s.ctl.Paused(), s.ctl.RatePerSec())
	case 'c', 'C':
		s.mode = modeInspect
		s.input = s.input[:0]
		s.hold(true)
		return formatClusterList(s.ctl.Clusters())
	case 'q', 'Q':
		s.stopped = true
		if s.ctl.Paused() {
			s.ctl.Resume() // let the scan wind down
		}
		s.ctl.Stop()
		return "hellhound: stopping — writing the partial report…\n"
	case 'h', 'H', '?':
		return consoleHelp + "\n"
	}
	return ""
}

func (s *interactive) setRate(rate int) string {
	s.ctl.SetRate(rate)
	if rate == 0 {
		return "hellhound: no rate limit\n"
	}
	return fmt.Sprintf("hellhound: rate limit now %d request(s)/sec\n", rate)
}

// inspectKey edits and runs inspector commands: a cluster number shows its
// sample, p<number> promotes it, Enter on an empty line (or Esc, c, q)
// closes the inspector.
func (s *interactive) inspectKey(b byte) string {
	switch {
	case b == '\r' || b == '\n':
		cmd := strings.TrimSpace(string(s.input))
		s.input = s.input[:0]
		if cmd == "" {
			return "\n" + s.closeInspector()
		}
		return "\n" + s.runInspect(cmd) + inspectPrompt
	case b == 0x7f || b == 0x08: // backspace
		if len(s.input) == 0 {
			return ""
		}
		s.input = s.input[:len(s.input)-1]
		return "\b \b"
	case len(s.input) == 0 && (b == 0x1b || b == 'c' || b == 'C' || b == 'q' || b == 'Q'):
		return "\n" + s.closeInspector()
	case b >= '0' && b <= '9', (b == 'p' || b == 'P') && len(s.input) == 0:
		if len(s.input) < 8 {
			s.input = append(s.input, b)
			return string(b)
		}
	}
	return ""
}

func (s *interactive) closeInspector() string {
	s.mode = modeNormal
	s.hold(false)
	return "hellhound: inspector closed — the scan log continues\n"
}

func (s *interactive) runInspect(cmd string) string {
	promote := cmd[0] == 'p' || cmd[0] == 'P'
	if promote {
		cmd = cmd[1:]
	}
	id, err := strconv.Atoi(cmd)
	if err != nil {
		return "  type a cluster number to see a sample, p<number> to promote it, or Enter to close\n"
	}
	if promote {
		n, ok := s.ctl.Promote(id)
		if !ok {
			return fmt.Sprintf("  no cluster %d\n", id)
		}
		return fmt.Sprintf("  promoted cluster %d: %d response(s) added to the findings; later responses like them are reported too\n", id, n)
	}
	for _, c := range s.ctl.Clusters() {
		if c.ID == id {
			return formatSample(c)
		}
	}
	return fmt.Sprintf("  no cluster %d\n", id)
}

const inspectPrompt = "inspect> "

// rateSteps are the limits + and - move between.
var rateSteps = []int{1, 2, 3, 5, 10, 20, 30, 50, 100, 150, 200, 300, 500, 1000}

// rateUp is the next limit above cur; past the last step, no limit (0).
func rateUp(cur int) int {
	if cur == 0 {
		return 0
	}
	for _, s := range rateSteps {
		if s > cur {
			return s
		}
	}
	return 0
}

// rateDown is the next limit below cur. With no limit set, it is the next
// step below the rate actually being sent (measured).
func rateDown(cur int, measured float64) int {
	base := cur
	if cur == 0 {
		if measured < 2 {
			return 50
		}
		base = int(measured)
	}
	for i := len(rateSteps) - 1; i >= 0; i-- {
		if rateSteps[i] < base {
			return rateSteps[i]
		}
	}
	return 1
}

func formatStatus(st scanStatus, paused bool, rate int) string {
	var b strings.Builder
	state := "running"
	if paused {
		state = "PAUSED"
	}
	limit := "no rate limit"
	if rate > 0 {
		limit = fmt.Sprintf("limit %d/s", rate)
	}
	fmt.Fprintf(&b, "hellhound: status: %s, phase %s, %s elapsed\n", state, st.Phase, st.Elapsed.Round(time.Second))
	if st.Dir != "" {
		fmt.Fprintf(&b, "  directory   %s\n", report.Clean(st.Dir))
	}
	fmt.Fprintf(&b, "  requests    %d sent, %.1f/s now (%s)\n", st.Sent, st.ReqPerSec, limit)
	fmt.Fprintf(&b, "  findings    %d\n", st.Findings)
	fmt.Fprintf(&b, "  suppressed  %d response(s) in %d cluster(s) — press c to inspect\n", st.Suppressed, st.Clusters)
	return b.String()
}

// maxClustersListed bounds the inspector's list.
const maxClustersListed = 25

func formatClusterList(cs []discover.ClusterSummary) string {
	var b strings.Builder
	b.WriteString("\nhellhound: cluster inspector (the scan keeps running; its log is held until you close this)\n")
	if len(cs) == 0 {
		b.WriteString("  nothing suppressed yet — clusters appear once directory scanning starts\n")
	}
	for i, c := range cs {
		if i == maxClustersListed {
			fmt.Fprintf(&b, "  … and %d smaller cluster(s)\n", len(cs)-maxClustersListed)
			break
		}
		tag := ""
		if c.Promoted {
			tag = " [promoted]"
		}
		fmt.Fprintf(&b, "  [%d] %6d × %d in %s%s\n       %s\n", c.ID, c.Count, c.Status, report.Clean(c.Dir), tag,
			report.Clean(analyze.Explain(c.Verdict, c.Status)))
	}
	b.WriteString("  <number> Enter: show a sample · p<number> Enter: promote to findings · Enter: close\n")
	b.WriteString(inspectPrompt)
	return b.String()
}

// sampleLines bounds the body preview.
const sampleLines = 20

func formatSample(c discover.ClusterSummary) string {
	var b strings.Builder
	fmt.Fprintf(&b, "  cluster %d: %d response(s), status %d in %s\n", c.ID, c.Count, c.Status, report.Clean(c.Dir))
	fmt.Fprintf(&b, "  why:     %s\n", report.Clean(analyze.Explain(c.Verdict, c.Status)))
	fmt.Fprintf(&b, "  sample:  %s (%d bytes, %s)\n", report.Clean(c.Sample.URL), c.Sample.Length, report.Clean(c.Sample.ContentType))
	b.WriteString("  ----\n")
	body := previewText(c.Sample.Body)
	lines := strings.Split(body, "\n")
	for i, l := range lines {
		if i == sampleLines {
			fmt.Fprintf(&b, "  … (%d more line(s))\n", len(lines)-sampleLines)
			break
		}
		if len(l) > 160 {
			l = l[:160] + "…"
		}
		b.WriteString("  | " + l + "\n")
	}
	b.WriteString("  ----\n")
	return b.String()
}

// previewText makes a response body safe to print on a terminal: invalid
// UTF-8 and control characters (escape sequences a hostile page could use
// to rewrite the screen) are replaced, tabs become spaces.
func previewText(body []byte) string {
	var b strings.Builder
	for len(body) > 0 {
		r, n := utf8.DecodeRune(body)
		body = body[n:]
		switch {
		case r == '\n':
			b.WriteByte('\n')
		case r == '\t':
			b.WriteString("  ")
		case r == '\r':
		case r == utf8.RuneError && n == 1, r < 0x20, r == 0x7f, r >= 0x80 && r < 0xa0:
			b.WriteRune('·')
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// rateMeter measures the request rate over the last few seconds from
// periodic samples of the sent counter.
type rateMeter struct {
	mu      sync.Mutex
	samples []rateSample
}

type rateSample struct {
	at   time.Time
	sent int64
}

const rateWindow = 5 * time.Second

func (m *rateMeter) Tick(at time.Time, sent int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.samples = append(m.samples, rateSample{at, sent})
	for len(m.samples) > 2 && at.Sub(m.samples[1].at) >= rateWindow {
		m.samples = m.samples[1:]
	}
}

func (m *rateMeter) Rate() float64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.samples) < 2 {
		return 0
	}
	a, z := m.samples[0], m.samples[len(m.samples)-1]
	dt := z.at.Sub(a.at).Seconds()
	if dt <= 0 {
		return 0
	}
	return float64(z.sent-a.sent) / dt
}
