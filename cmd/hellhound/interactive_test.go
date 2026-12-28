package main

import (
	"strings"
	"testing"
	"time"

	"github.com/securewithharshitrajput/hellhound/internal/analyze"
	"github.com/securewithharshitrajput/hellhound/internal/discover"
)

type fakeControl struct {
	paused   bool
	rate     int
	measured float64
	stopped  int
	promoted []int
	clusters []discover.ClusterSummary
}

func (f *fakeControl) Pause()          { f.paused = true }
func (f *fakeControl) Resume()         { f.paused = false }
func (f *fakeControl) Paused() bool    { return f.paused }
func (f *fakeControl) SetRate(n int)   { f.rate = n }
func (f *fakeControl) RatePerSec() int { return f.rate }
func (f *fakeControl) Stop()           { f.stopped++ }
func (f *fakeControl) Status() scanStatus {
	return scanStatus{Phase: "directory discovery", Dir: "/admin/", ReqPerSec: f.measured, Sent: 1234, Findings: 7, Suppressed: 900, Clusters: len(f.clusters), Elapsed: 42 * time.Second}
}
func (f *fakeControl) Clusters() []discover.ClusterSummary { return f.clusters }
func (f *fakeControl) Promote(id int) (int, bool) {
	for i := range f.clusters {
		if f.clusters[i].ID == id {
			f.promoted = append(f.promoted, id)
			f.clusters[i].Promoted = true
			return f.clusters[i].Count, true
		}
	}
	return 0, false
}

func keys(s *interactive, in string) string {
	var out strings.Builder
	for i := 0; i < len(in); i++ {
		out.WriteString(s.Key(in[i]))
	}
	return out.String()
}

func TestConsolePauseRateStatusStop(t *testing.T) {
	f := &fakeControl{measured: 87}
	s := newInteractive(f, nil)
	if out := keys(s, "p"); !f.paused || !strings.Contains(out, "paused") {
		t.Errorf("p: paused=%v %q", f.paused, out)
	}
	if out := keys(s, "p"); f.paused || !strings.Contains(out, "resumed") {
		t.Errorf("second p: paused=%v %q", f.paused, out)
	}
	// No limit set: - picks the step below the measured 87 req/s.
	if keys(s, "-"); f.rate != 50 {
		t.Errorf("- from no limit at 87/s = %d, want 50", f.rate)
	}
	if out := keys(s, "-"); f.rate != 30 || !strings.Contains(out, "30 request(s)/sec") {
		t.Errorf("- = %d %q", f.rate, out)
	}
	if keys(s, "++"); f.rate != 100 {
		t.Errorf("++ from 30 = %d, want 100", f.rate)
	}
	f.rate = 1000
	if out := keys(s, "+"); f.rate != 0 || !strings.Contains(out, "no rate limit") {
		t.Errorf("+ past the top = %d %q", f.rate, out)
	}
	f.rate = 1
	if keys(s, "-"); f.rate != 1 {
		t.Errorf("- never goes below 1: %d", f.rate)
	}
	out := keys(s, "s")
	for _, want := range []string{"phase directory discovery", "/admin/", "1234 sent", "87.0/s", "limit 1/s", "findings    7", "900 response(s) in 0 cluster(s)"} {
		if !strings.Contains(out, want) {
			t.Errorf("status lacks %q:\n%s", want, out)
		}
	}
	if keys(s, "x"); f.stopped != 0 {
		t.Error("an unknown key did something")
	}
	f.paused = true
	if out := keys(s, "q"); f.stopped != 1 || f.paused || !strings.Contains(out, "partial report") {
		t.Errorf("q: stopped=%d paused=%v %q", f.stopped, f.paused, out)
	}
	if out := keys(s, "qps"); out != "" || f.stopped != 1 {
		t.Errorf("keys after q must be ignored: %q", out)
	}
}

func TestConsoleClusterInspector(t *testing.T) {
	f := &fakeControl{clusters: []discover.ClusterSummary{
		{ID: 1, Dir: "/", Stage: analyze.StageShape, Status: 200, Count: 4812,
			Verdict: analyze.Verdict{Stage: analyze.StageShape, BaselineStatus: 200, Distance: 2, Threshold: 8},
			Sample:  discover.Sample{URL: "http://t/zzz", Status: 200, Length: 31, ContentType: "text/html", Body: []byte("<h1>Not here</h1>\n\x1b[2Jevil\tpage")}},
		{ID: 2, Dir: "/api/", Stage: analyze.StageNoBaselineMatch, Status: 403, Count: 12, Override: "-fc",
			Verdict: analyze.Verdict{Stage: analyze.StageNoBaselineMatch, Override: "-fc"}},
	}}
	var held []bool
	s := newInteractive(f, func(on bool) { held = append(held, on) })
	out := keys(s, "c")
	if s.mode != modeInspect || len(held) != 1 || !held[0] {
		t.Fatalf("c must open the inspector and hold the log: mode=%v held=%v", s.mode, held)
	}
	for _, want := range []string{"[1]   4812 × 200 in /", "same page shape as the status-200 not-found page (distance 2, same-page limit 8)", "[2]     12 × 403 in /api/", "hidden by -fc", "inspect> "} {
		if !strings.Contains(out, want) {
			t.Errorf("list lacks %q:\n%s", want, out)
		}
	}
	// In the inspector, p and q are commands, not pause and stop.
	out = keys(s, "1\r")
	if f.paused || !strings.Contains(out, "sample:  http://t/zzz (31 bytes, text/html)") || !strings.Contains(out, "| <h1>Not here</h1>") {
		t.Errorf("sample view:\n%s", out)
	}
	if strings.Contains(out, "\x1b") || !strings.Contains(out, "·[2Jevil  page") {
		t.Errorf("the sample must be made safe for the terminal: %q", out)
	}
	out = keys(s, "p2\r")
	if len(f.promoted) != 1 || f.promoted[0] != 2 || !strings.Contains(out, "promoted cluster 2: 12 response(s)") {
		t.Errorf("promote: %v %q", f.promoted, out)
	}
	if out := keys(s, "p9\r"); !strings.Contains(out, "no cluster 9") {
		t.Errorf("unknown cluster: %q", out)
	}
	if out := keys(s, "12\x7f\r"); !strings.Contains(out, "\b \b") || !strings.Contains(out, "sample:  http://t/zzz") {
		t.Errorf("backspace editing: %q", out) // "12", backspace -> "1"
	}
	out = keys(s, "\r")
	if s.mode != modeNormal || len(held) != 2 || held[1] || !strings.Contains(out, "inspector closed") {
		t.Errorf("Enter on an empty line must close and release: mode=%v held=%v %q", s.mode, held, out)
	}
	if keys(s, "c"); s.mode != modeInspect {
		t.Fatal("reopen")
	}
	if keys(s, "q"); s.mode != modeNormal || f.stopped != 0 {
		t.Errorf("q in the inspector closes it without stopping the scan: mode=%v stopped=%d", s.mode, f.stopped)
	}
}

func TestRateMeter(t *testing.T) {
	var m rateMeter
	t0 := time.Unix(1000, 0)
	if m.Rate() != 0 {
		t.Error("no samples")
	}
	for i := 0; i <= 10; i++ {
		m.Tick(t0.Add(time.Duration(i)*time.Second), int64(i*20))
	}
	if r := m.Rate(); r < 19.9 || r > 20.1 {
		t.Errorf("rate %v, want 20", r)
	}
	m.Tick(t0.Add(11*time.Second), 200) // stalled: the window notices
	if r := m.Rate(); r >= 20 {
		t.Errorf("rate after a stall %v, want below 20", r)
	}
}

func TestProgressHold(t *testing.T) {
	var b strings.Builder
	p := &progress{w: &b, width: 80}
	p.hold(true)
	p.Println("log %d", 1)
	p.raw("log 2\n")
	p.direct("inspector\n")
	if b.String() != "inspector\n" {
		t.Errorf("while held only direct output is written: %q", b.String())
	}
	p.hold(false)
	if b.String() != "inspector\nlog 1\nlog 2\n" {
		t.Errorf("release writes the held log in order: %q", b.String())
	}
}
