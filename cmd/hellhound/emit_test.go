package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/securewithharshitrajput/hellhound/internal/analyze"
	"github.com/securewithharshitrajput/hellhound/internal/discover"
	"github.com/securewithharshitrajput/hellhound/internal/report"
)

func sampleOutput(e *emitter) {
	e.crawl([]discover.CrawlResult{{URL: "http://t/about", Status: 200, Depth: 1}, {URL: "http://t/admin", Status: 302}},
		[]discover.Form{{Page: "http://t/", Action: "http://t/login", Method: "POST", Fields: []string{"user", "pass"}, HasPassword: true}})
	listed := []discover.Result{{URL: "http://t/admin", Status: 302, Verdict: analyze.Verdict{Reason: "needs login"}}, {URL: "http://t/.env", Status: 200}}
	known := []discover.Result{{URL: "http://t/robots.txt", Status: 200}}
	rep := report.JSONReport{SecurityFindings: []discover.SecurityFinding{{Type: "sensitive-file", Severity: "high", URL: "http://t/.env", Evidence: "DB_PASSWORD"}}}
	e.findings(rep, listed, known)
	e.record("passive", "http://t/old-admin", map[string]any{"status": 200})
}

// -silent: one URL per line, each once, nothing else.
func TestSilentPrintsEachURLOnce(t *testing.T) {
	var b bytes.Buffer
	sampleOutput(newEmitterTo(modeSilent, "http://t", &b))
	want := "http://t/about\nhttp://t/admin\nhttp://t/.env\nhttp://t/robots.txt\nhttp://t/old-admin\n"
	if b.String() != want {
		t.Errorf("silent output:\n%s\nwant:\n%s", b.String(), want)
	}
}

// -jsonl: every line is a JSON object carrying type and target, with the
// right kinds in the right order.
func TestJSONLRecords(t *testing.T) {
	var b bytes.Buffer
	sampleOutput(newEmitterTo(modeJSONL, "http://t", &b))
	var kinds []string
	for _, line := range strings.Split(strings.TrimSpace(b.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("not JSON: %q (%v)", line, err)
		}
		if m["target"] != "http://t" {
			t.Errorf("record without target: %q", line)
		}
		kinds = append(kinds, m["type"].(string))
		if m["type"] == "security" && (m["severity"] != "high" || m["finding"] != "sensitive-file") {
			t.Errorf("security record lost its fields: %q", line)
		}
		if m["type"] == "form" && m["has_password"] != true {
			t.Errorf("form record lost has_password: %q", line)
		}
	}
	if got := strings.Join(kinds, " "); got != "crawl crawl form finding finding known security passive" {
		t.Errorf("record kinds = %s", got)
	}
}

// Text mode writes nothing through the emitter (the report does that).
func TestTextModeEmitsNothing(t *testing.T) {
	var b bytes.Buffer
	sampleOutput(newEmitterTo(modeText, "http://t", &b))
	if b.Len() != 0 {
		t.Errorf("text mode emitted %q", b.String())
	}
}

// Hostile text in a URL is neutralised, not passed to the terminal.
func TestEmitCleansControlCharacters(t *testing.T) {
	var b bytes.Buffer
	newEmitterTo(modeSilent, "http://t", &b).record("finding", "http://t/\x1b[31mred", nil)
	if strings.Contains(b.String(), "\x1b") {
		t.Errorf("escape sequence passed through: %q", b.String())
	}
}
