package main

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testFlagSet() *flag.FlagSet {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.String("u", "", "")
	fs.String("l", "", "")
	fs.String("json", "", "")
	fs.String("w", "", "")
	fs.Int("depth", 2, "")
	fs.Bool("crawl", false, "")
	fs.Bool("jsonl", false, "")
	return fs
}

func TestChildArgsRewritesPerTarget(t *testing.T) {
	args := []string{"-l", "targets.txt", "-w", "words.txt", "-crawl", "--depth=3", "-json", "out/report.json", "-jsonl"}
	got := strings.Join(childArgs(testFlagSet(), args, "https://app.example.com:8443/base"), " ")
	want := "-w words.txt -crawl -depth 3 -json out/report.app.example.com_8443_base.json -jsonl -u https://app.example.com:8443/base -no-banner"
	if got != want {
		t.Errorf("childArgs =\n %s\nwant\n %s", got, want)
	}
}

func TestReadTargets(t *testing.T) {
	p := filepath.Join(t.TempDir(), "t.txt")
	os.WriteFile(p, []byte("\uFEFF# scope\nexample.com\n\nhttp://a.test:8080\nexample.com\n  https://b.test/app  \n"), 0o644)
	got, err := readTargets(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, " ") != "https://example.com http://a.test:8080 https://b.test/app" {
		t.Errorf("readTargets = %v", got)
	}
}

func TestSilentWriterKeepsOnlyErrors(t *testing.T) {
	var b strings.Builder
	w := silentWriter{w: &b}
	w.Write([]byte("hellhound: crawling...\nhellhound: target is not reachable: refused\nhellhound: done in 2s\n"))
	if b.String() != "hellhound: target is not reachable: refused\n" {
		t.Errorf("silent log = %q", b.String())
	}
}

func TestParseRawRequest(t *testing.T) {
	raw := "POST /api/login?lang=en HTTP/1.1\r\nHost: app.example.com\r\nCookie: sid=abc\r\nContent-Type: application/json\r\nContent-Length: 40\r\n\r\n{\"user\":\"admin\",\"pass\":\"FUZZ\"}\r\n"
	tm, err := parseRawRequest([]byte(raw), "https")
	if err != nil {
		t.Fatal(err)
	}
	if tm.Method != "POST" || tm.URL != "https://app.example.com/api/login?lang=en" || tm.Body != `{"user":"admin","pass":"FUZZ"}` {
		t.Errorf("template = %+v", tm)
	}
	if tm.Headers["Cookie"] != "sid=abc" || tm.Headers["Content-Length"] != "" || !tm.HasKeyword() {
		t.Errorf("headers = %v", tm.Headers)
	}
	if _, err := parseRawRequest([]byte("GET / HTTP/1.1\n\n"), "https"); err == nil {
		t.Error("a request without Host should be rejected")
	}
}

func TestParseDelay(t *testing.T) {
	lo, hi, err := parseDelay("0.5-2")
	if err != nil || lo != 500*time.Millisecond || hi != 2*time.Second {
		t.Errorf("0.5-2: %s %s %v", lo, hi, err)
	}
	if lo, hi, _ := parseDelay("0.1"); lo != 100*time.Millisecond || hi != lo {
		t.Errorf("0.1: %s %s", lo, hi)
	}
	for _, bad := range []string{"x", "2-1", "-1", "0.1-x", "700"} {
		if _, _, err := parseDelay(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestParseExts(t *testing.T) {
	got, err := parseExts(".bak, .old,,~")
	if err != nil || strings.Join(got, "|") != "|.bak|.old|~" {
		t.Errorf("parseExts = %q, %v", got, err)
	}
	if _, err := parseExts(".bak,bad"); err == nil || !strings.Contains(err.Error(), `invalid -ext entry "bad"`) {
		t.Errorf("bad entry: %v", err)
	}
}
