package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/securewithharshitrajput/hellhound/internal/discover"
	"github.com/securewithharshitrajput/hellhound/internal/report"
)

// Output modes. "text" is the human-readable report. "silent" prints only
// result URLs, one per line, so the output can be piped straight into
// another tool (httpx, nuclei, a file of targets). "jsonl" prints one JSON
// object per result, the format katana and the ProjectDiscovery tools use.
const (
	modeText   = "text"
	modeSilent = "silent"
	modeJSONL  = "jsonl"
)

// emitter writes results to stdout in the chosen mode. It is used from a
// single goroutine at a time per phase, but locks anyway so a later
// concurrent caller cannot interleave lines.
type emitter struct {
	mode   string
	target string
	w      *bufio.Writer
	mu     sync.Mutex
	seen   map[string]bool // silent mode prints each URL once
}

func newEmitter(mode, target string) *emitter { return newEmitterTo(mode, target, os.Stdout) }

// newEmitterTo writes to w instead of stdout (tests).
func newEmitterTo(mode, target string, w io.Writer) *emitter {
	return &emitter{mode: mode, target: target, w: bufio.NewWriter(w), seen: map[string]bool{}}
}

func (e *emitter) text() bool { return e.mode == modeText }

func (e *emitter) flush() {
	e.mu.Lock()
	e.w.Flush()
	e.mu.Unlock()
}

// record writes one JSON line (jsonl mode) or the URL (silent mode).
func (e *emitter) record(kind, url string, fields map[string]any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	switch e.mode {
	case modeSilent:
		if url == "" || e.seen[url] {
			return
		}
		e.seen[url] = true
		fmt.Fprintln(e.w, report.Clean(url))
	case modeJSONL:
		m := map[string]any{"type": kind, "target": e.target}
		if url != "" {
			m["url"] = report.Clean(url)
		}
		for k, v := range fields {
			if s, ok := v.(string); ok {
				v = report.Clean(s)
			}
			m[k] = v
		}
		b, _ := json.Marshal(m)
		e.w.Write(append(b, '\n'))
	}
	e.w.Flush() // one line at a time: a pipeline sees results as they come
}

func (e *emitter) crawl(results []discover.CrawlResult, forms []discover.Form) {
	for _, c := range results {
		e.record("crawl", c.URL, map[string]any{"status": c.Status, "depth": c.Depth})
	}
	for _, f := range forms {
		if e.mode == modeJSONL {
			e.record("form", f.Action, map[string]any{"page": f.Page, "method": f.Method, "fields": f.Fields,
				"has_password": f.HasPassword, "has_file": f.HasFile, "has_token": f.HasToken})
		}
	}
}

func (e *emitter) findings(rep report.JSONReport, listed, known []discover.Result) {
	groups := []struct {
		kind string
		rs   []discover.Result
	}{{"finding", listed}, {"known", known}}
	for _, g := range groups {
		for _, r := range g.rs {
			e.record(g.kind, r.URL, map[string]any{"status": r.Status, "length": r.Length, "words": r.Words,
				"lines": r.Lines, "depth": r.Depth, "reason": r.Verdict.Reason, "redirect": r.RedirectTo})
		}
	}
	if e.mode == modeJSONL {
		for _, f := range rep.SecurityFindings {
			e.record("security", f.URL, map[string]any{"finding": f.Type, "severity": f.Severity,
				"description": f.Description, "evidence": f.Evidence})
		}
	}
}

// silentWriter keeps only errors from the log in -silent mode, so a failed
// scan still says why while a successful one prints nothing but results.
type silentWriter struct{ w io.Writer }

func (s silentWriter) Write(b []byte) (int, error) {
	for _, line := range strings.SplitAfter(string(b), "\n") {
		l := strings.ToLower(line)
		if strings.Contains(l, "error") || strings.Contains(l, "not reachable") || strings.Contains(l, "cannot ") ||
			strings.Contains(l, "invalid") || strings.HasPrefix(l, "usage:") {
			io.WriteString(s.w, line)
		}
	}
	return len(b), nil
}
