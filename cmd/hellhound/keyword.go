package main

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/securewithharshitrajput/hellhound/internal/banner"
	"github.com/securewithharshitrajput/hellhound/internal/discover"
	"github.com/securewithharshitrajput/hellhound/internal/engine"
	"github.com/securewithharshitrajput/hellhound/internal/report"
)

// keywordBase validates a FUZZ-mode target: an http(s) URL with a host,
// FUZZ allowed anywhere (path, query, subdomain). It returns the URL's
// origin, used for scope and reporting.
func keywordBase(raw string) (string, error) {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return "", fmt.Errorf("URL must start with http:// or https://")
	}
	u, err := url.Parse(strings.ReplaceAll(strings.TrimSpace(raw), discover.Keyword, "fuzz"))
	if err != nil {
		return "", err
	}
	if u.Hostname() == "" {
		return "", fmt.Errorf("URL has no host")
	}
	if u.User != nil {
		return "", fmt.Errorf("URL must not embed credentials; pass them with -H \"Authorization: ...\"")
	}
	return strings.ToLower(u.Scheme) + "://" + u.Host, nil
}

// keywordHostMatcher allows the hosts a FUZZ subdomain template can
// produce (FUZZ.example.com -> anything.example.com), and nothing else.
func keywordHostMatcher(pattern string) func(string) bool {
	quoted := regexp.QuoteMeta(strings.ToLower(pattern))
	re := regexp.MustCompile("^" + strings.ReplaceAll(quoted, "fuzz", `[a-z0-9_\-.]+`) + "$")
	return func(rawURL string) bool { return re.MatchString(hostOf(rawURL)) }
}

// runKeywordMode fuzzes one request template and reports like a discovery
// scan. It returns the process exit code.
func runKeywordMode(ctx context.Context, eng *engine.Engine, t discover.Template, lists [][]string, mode string, opts discover.Options,
	target string, em *emitter, jsonOut, csvOut, sarifOut string, replay func([]discover.Result)) int {
	if len(lists) == 0 {
		ui.Println("hellhound: invalid arguments: FUZZ mode needs a wordlist (-w file)")
		return 2
	}
	if mode == "" {
		mode = "clusterbomb"
	}
	where := []string{}
	if strings.Contains(t.URL, discover.Keyword) {
		where = append(where, "URL")
	}
	if len(t.Headers) > 0 {
		where = append(where, "header")
	}
	if strings.Contains(t.Body, discover.Keyword) {
		where = append(where, "body")
	}
	ui.Printf("hellhound: FUZZ mode — calibrating, then fuzzing the %s with %s (%s)...\n",
		strings.Join(where, " + "), workload(lists, mode), mode)
	start := time.Now()
	sentBefore, backoffsBefore := eng.Sent.Load(), eng.Backoffs.Load()
	results, err := discover.KeywordFuzzMulti(ctx, eng, t, lists, mode, opts)
	ui.Clear()
	if err != nil {
		ui.Printf("hellhound: error: %v\n", err)
		return 1
	}
	ui.Printf("hellhound: done in %s, %s (%d backoff pauses)\n\n", time.Since(start).Round(time.Millisecond), sentSummary(eng.Sent.Load()-sentBefore, eng.Sent.Load()), eng.Backoffs.Load()-backoffsBefore)
	rep := report.Build(target, results)
	if em.text() {
		report.WriteSummary(os.Stdout, rep)
	} else {
		em.findings(rep, results, nil)
	}
	replay(results)
	report.SARIFVersion = banner.Version
	okJSON := writeOutput("JSON", jsonOut, rep, report.WriteJSON)
	okCSV := writeOutput("CSV", csvOut, rep, report.WriteCSV)
	okSARIF := writeOutput("SARIF", sarifOut, rep, report.WriteSARIF)
	if !okJSON || !okCSV || !okSARIF {
		return 1
	}
	if ctx.Err() != nil {
		return 130
	}
	return 0
}

// workload describes how many requests a FUZZ run will send, so the operator
// sees a clusterbomb's product before it starts.
func workload(lists [][]string, mode string) string {
	if len(lists) == 1 {
		return fmt.Sprintf("%d words", len(lists[0]))
	}
	sizes := make([]string, len(lists))
	for i, l := range lists {
		sizes[i] = fmt.Sprint(len(l))
	}
	if mode == "pitchfork" {
		n := len(lists[0])
		for _, l := range lists[1:] {
			if len(l) < n {
				n = len(l)
			}
		}
		return fmt.Sprintf("%s paired = %d requests", strings.Join(sizes, " × "), n)
	}
	total := len(lists[0])
	for _, l := range lists[1:] {
		total *= len(l)
	}
	return fmt.Sprintf("%s = %d requests", strings.Join(sizes, " × "), total)
}

// parseRawRequest reads a raw HTTP request (as saved from Burp or ZAP) and
// turns it into a FUZZ template: method, path, headers and body as written.
// The URL is proto://Host + path. Content-Length is dropped (it is
// recomputed for every word); the Host header becomes the URL's host.
func parseRawRequest(data []byte, proto string) (discover.Template, error) {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	head, body, _ := strings.Cut(text, "\n\n")
	lines := strings.Split(head, "\n")
	if len(lines) == 0 {
		return discover.Template{}, fmt.Errorf("empty request")
	}
	parts := strings.Fields(lines[0])
	if len(parts) < 2 {
		return discover.Template{}, fmt.Errorf("first line %q is not \"METHOD /path HTTP/1.1\"", lines[0])
	}
	t := discover.Template{Method: strings.ToUpper(parts[0]), Headers: map[string]string{}}
	host := ""
	for _, l := range lines[1:] {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch strings.ToLower(k) {
		case "host":
			host = v
		case "content-length":
		default:
			t.Headers[k] = v
		}
	}
	if host == "" {
		return discover.Template{}, fmt.Errorf("the request has no Host header")
	}
	path := parts[1]
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		t.URL = path // absolute-form request line (sent to a proxy)
	} else {
		t.URL = proto + "://" + host + path
	}
	t.Body = strings.TrimRight(body, "\n")
	return t, nil
}
