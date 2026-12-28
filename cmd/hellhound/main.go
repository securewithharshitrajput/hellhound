// hellhound is a calibrated content-discovery tool: it auto-learns each
// target directory's "not found" fingerprint before fuzzing it (so you
// don't hand-tune -fc/-fs like you would with ffuf), clusters near-
// identical hits so a templated section doesn't flood the output, mines
// the target's own JS/robots.txt for real path fragments to extend the
// wordlist, and can read OpenAPI/GraphQL schemas directly when exposed.
//
// For authorized security testing only.
package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/securewithharshitrajput/hellhound/internal/banner"
	"github.com/securewithharshitrajput/hellhound/internal/discover"
	"github.com/securewithharshitrajput/hellhound/internal/engine"
	"github.com/securewithharshitrajput/hellhound/internal/render"
	"github.com/securewithharshitrajput/hellhound/internal/report"
	"github.com/securewithharshitrajput/hellhound/internal/scope"
	"github.com/securewithharshitrajput/hellhound/internal/style"
	"path"
	"sort"
)

// headerFlag lets -H be repeated on the command line (flag.String only
// keeps the last value), e.g. -H "Authorization: Bearer x" -H "X-Foo: bar".
type headerFlag map[string]string

func (h headerFlag) String() string {
	return fmt.Sprintf("%d header(s)", len(h))
}

// wordlistFlag lets -w be repeated. One file is the normal case; several
// files feed the numbered placeholders (FUZZ, FUZZ2, …) of a FUZZ template
// in clusterbomb or pitchfork mode, as ffuf does.
type wordlistFlag []string

func (w *wordlistFlag) String() string { return strings.Join(*w, ",") }

func (w *wordlistFlag) Set(v string) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("wordlist path must not be empty")
	}
	*w = append(*w, v)
	return nil
}

func (h headerFlag) Set(v string) error {
	k, val, ok := strings.Cut(v, ":")
	if !ok {
		return fmt.Errorf("expected \"Name: value\", got %q", v)
	}
	k, val = strings.TrimSpace(k), strings.TrimSpace(val)
	if k == "" || strings.ContainsAny(k, " \t\r\n\"(),/:;<=>?@[\\]{}") {
		return fmt.Errorf("%q is not a valid header name", k)
	}
	if strings.ContainsAny(val, "\r\n\x00") {
		return fmt.Errorf("header %s: the value must be a single line", k)
	}
	h[k] = val
	return nil
}

// crawlSubdomains is -subdomains: the crawl and -passive may cover the
// target's root domain and its subdomains.
var crawlSubdomains bool

// crawlAvoidLogout: the crawl carries credentials, so logout links are not followed.
var crawlAvoidLogout bool

func main() {
	o, code, exit := parseCLI(os.Args[1:])
	if exit {
		os.Exit(code)
	}
	r, err := NewRunner(o)
	if err != nil {
		ui.Printf("hellhound: %v\n", err)
		os.Exit(2)
	}

	// A plain context.Background() here would mean Ctrl+C just kills the
	// process outright — no partial results, no cleanup, matching neither
	// ffuf's nor katana's behavior (both print what they have so far on
	// interrupt). signal.NotifyContext cancels ctx on SIGINT/SIGTERM instead;
	// Engine and Discoverer already check ctx.Done() throughout, so an
	// in-progress scan winds down and whatever was found before the
	// interrupt still gets reported.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// The first interrupt winds the scan down and prints partial results.
	// Restore default signal handling as soon as it arrives, so a second
	// Ctrl+C always terminates the process immediately.
	//
	// Ctrl+C also reaches every other program in the pipeline: in
	// "hellhound ... | tee scan.txt", tee exits at once, and the next write
	// to stdout would kill hellhound with SIGPIPE before it wrote its
	// -json/-csv/-sarif files. Ignoring SIGPIPE from then on turns those
	// writes into ordinary errors, so the report files are still written.
	go func() {
		<-ctx.Done()
		stop()
		signal.Ignore(syscall.SIGPIPE)
	}()

	code = r.Run(ctx)
	stop()
	r.Close()
	if code != 0 {
		os.Exit(code)
	}
}

// runSecurityScans runs every Tier-A detector concurrently and merges the
// findings. Order of lines in stderr is not critical; findings land in the
// returned slice with their severities intact so the reporter can sort.
//
// rootSens are the sensitive-file findings at the root, probed before
// fuzzing. When passiveOnly is set (the user interrupted the scan), no new
// requests are sent: only the checks that work on what was already
// captured run, so Ctrl+C still yields a security section without the tool
// continuing to touch a target the user asked it to stop on.
func runSecurityScans(ctx context.Context, eng *engine.Engine, baseURL string, results []discover.Result, rootSens []discover.SecurityFinding, passiveOnly bool) []discover.SecurityFinding {
	start := time.Now()
	if passiveOnly {
		ui.Printf("\nhellhound: interrupted — running only the security checks that need no further requests (dir listings, info-disclosure headers); sensitive files were checked at the root before fuzzing\n")
	} else {
		ui.Printf("\nhellhound: running Tier-A security checks (sensitive files, dir listings, dangerous methods, open-redirect, info-disclosure)...\n")
	}

	findings := append([]discover.SecurityFinding{}, rootSens...)

	// Dir-listing and info-disclosure use already-captured bodies/headers.
	findings = append(findings, discover.ClassifyDirListings(results)...)
	findings = append(findings, discover.CaptureInfoDisclosure(results)...)
	if passiveOnly {
		ui.Printf("hellhound: security checks done in %s — %d finding(s)\n", time.Since(start).Round(time.Millisecond), len(findings))
		return findings
	}

	// Sensitive-file probes in the discovered directories (the root was
	// probed before fuzzing).
	ui.Printf("hellhound: security: probing sensitive files in discovered directories...\n")
	sens, skipped := discover.ScanSensitiveIn(ctx, eng, baseURL, results, false)
	findings = append(findings, sens...)
	if skipped > 0 {
		ui.Printf("hellhound: sensitive-file probes ran at the root and the first 10 discovered directories; %d more directories were not probed\n", skipped)
	}

	// 4) Dangerous HTTP methods (one OPTIONS per unique discovered URL).
	urls := make([]string, 0, len(results))
	for _, r := range results {
		if r.Status >= 200 && r.Status < 400 {
			urls = append(urls, r.URL)
		}
	}
	if ctx.Err() == nil {
		ui.Printf("hellhound: security: checking HTTP methods on %d URL(s)...\n", len(urls))
	}
	findings = append(findings, discover.ScanDangerousMethods(ctx, eng, urls)...)

	// 5) Open-redirect classification (probes any discovered URL carrying a
	// redirect-shaped parameter — most discovered URLs have no query string,
	// so the extra request volume is small).
	findings = append(findings, discover.ScanOpenRedirects(ctx, eng, urls)...)

	// 6) Security headers and CORS on the start page (three requests).
	findings = append(findings, discover.ScanHeaderPolicy(ctx, eng, baseURL)...)

	// 7) Directory listings behind "/x" -> "/x/" redirects.
	findings = append(findings, discover.ScanDirectoryListings(ctx, eng, results)...)

	// 8) Test/staging/backup copies of the site (/test/, /staging/, /old/).
	findings = append(findings, discover.ScanExposedCopies(ctx, eng, baseURL, results)...)

	ui.Printf("hellhound: security checks done in %s — %d finding(s)\n", time.Since(start).Round(time.Millisecond), len(findings))
	return findings
}

// knownKey normalizes a URL for the known-pages set: no trailing slash,
// no query or fragment.
func knownKey(rawURL string) string {
	if i := strings.IndexAny(rawURL, "?#"); i >= 0 {
		rawURL = rawURL[:i]
	}
	return strings.TrimRight(rawURL, "/")
}

// isKnown reports whether a fuzzing hit is a page the site already
// publishes (its sitemap or a crawled link), or a static asset whose name
// was mined from the site's own pages: confirmed, but not a discovery.
func isKnown(known, expected map[string]bool, baseURL string, r discover.Result) bool {
	if known[knownKey(r.URL)] {
		return true
	}
	p := strings.TrimPrefix(knownKey(r.URL), baseURL)
	if r.Status < 200 || r.Status >= 300 {
		return false
	}
	return standardPublicFiles[p] || (discover.IsStaticAsset(p) && expected[strings.TrimPrefix(p, "/")])
}

// standardPublicFiles exist on most sites by convention and are meant to be
// public; finding them is not a discovery.
var standardPublicFiles = map[string]bool{
	"/robots.txt": true, "/sitemap.xml": true, "/favicon.ico": true,
	"/site.webmanifest": true, "/manifest.json": true, "/apple-touch-icon.png": true,
}

// errUnwrapPath returns the error from stat-ing path (nil if it exists).
func errUnwrapPath(path string) error {
	_, err := os.Stat(path)
	return err
}

// validateFlags rejects numeric flag values that cannot produce a meaningful
// scan, with a message naming the flag, instead of hanging, panicking or
// silently doing something else.
func validateFlags(concurrency, depth, calibN, rate, maxBodyKB, crawlDepth, crawlMax int, timeout time.Duration) error {
	switch {
	case concurrency < 1 || concurrency > 1000:
		return fmt.Errorf("-c must be between 1 and 1000 (got %d)", concurrency)
	case depth < 0:
		return fmt.Errorf("-depth must be 0 or more (got %d)", depth)
	case calibN < 2:
		return fmt.Errorf("-calibrate must be at least 2 (got %d): fewer probes cannot tell a stable not-found page from a changing one", calibN)
	case rate < 0:
		return fmt.Errorf("-rate must be 0 (unlimited) or more (got %d)", rate)
	case maxBodyKB < 1:
		return fmt.Errorf("-maxbody must be at least 1 KB (got %d)", maxBodyKB)
	case crawlDepth < 1:
		return fmt.Errorf("-crawl-depth must be at least 1 (got %d)", crawlDepth)
	case crawlMax < 1:
		return fmt.Errorf("-crawl-max must be at least 1 (got %d)", crawlMax)
	case timeout < 100*time.Millisecond:
		return fmt.Errorf("-timeout must be at least 100ms (got %s)", timeout)
	}
	return nil
}

// normalizeTarget validates -u and returns the base URL every phase builds
// on: an absolute http(s) URL with a lowercase scheme, an optional path
// prefix, no trailing slash, and nothing that cannot be scanned as a
// directory (query string, fragment) or that would end up in reports
// (embedded credentials).
func normalizeTarget(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	lower := strings.ToLower(raw)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return "", fmt.Errorf("URL must start with http:// or https://")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	switch {
	case u.Hostname() == "":
		return "", fmt.Errorf("URL has no host")
	case u.RawQuery != "" || u.ForceQuery:
		return "", fmt.Errorf("URL must not contain a query string — give the base URL to scan under, e.g. %s://%s%s", strings.ToLower(u.Scheme), u.Host, u.Path)
	case u.Fragment != "" || strings.Contains(raw, "#"):
		return "", fmt.Errorf("URL must not contain a #fragment")
	case u.User != nil:
		return "", fmt.Errorf("URL must not embed credentials (they would be written into every report line); pass them with -H \"Authorization: Basic <base64 user:pass>\"")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	return strings.TrimRight(u.Scheme+"://"+u.Host+u.EscapedPath(), "/"), nil
}

// validExt reports whether e is a plausible file extension or backup suffix.
func validExt(e string) bool {
	if e[0] != '.' && e[0] != '~' {
		return false
	}
	for i := 0; i < len(e); i++ {
		c := e[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' || c == '~') {
			return false
		}
	}
	return !strings.Contains(e, "..")
}

// readListFile loads a one-entry-per-line file given with a flag. Unlike a
// warning-and-continue, a file that was asked for but cannot be read is an
// error: the scan the operator wanted is not the scan that would run.
func readListFile(flagName, path string) ([]string, error) {
	if path == "" {
		return nil, nil
	}
	if st, err := os.Stat(path); err == nil && st.IsDir() {
		return nil, fmt.Errorf("%s %s is a directory, not a file", flagName, path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s file: %v", flagName, err)
	}
	out := parseList(data)
	if len(out) == 0 {
		return nil, fmt.Errorf("%s %s contains no usable entries", flagName, path)
	}
	return out, nil
}

// checkWritable makes sure each requested report file can be created,
// without truncating an existing one yet.
func checkWritable(paths ...string) error {
	for _, p := range paths {
		if p == "" {
			continue
		}
		_, statErr := os.Stat(p)
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE, 0o644)
		if err != nil {
			return fmt.Errorf("cannot write report file: %v", err)
		}
		f.Close()
		if os.IsNotExist(statErr) {
			os.Remove(p) // leave no empty file behind if the scan is aborted
		}
	}
	return nil
}

// writeOutput writes rep to path using the given format writer, exiting on
// any error. A no-op when path is empty, so each -json/-csv/-sarif flag is
// independent and any combination can be produced in one run.
//
// It reports a failure instead of exiting: the other formats are still
// written, and the browser (with -render) is still shut down and its
// profile removed before the process exits with code 1.
func writeOutput(label, path string, rep report.JSONReport, write func(io.Writer, report.JSONReport) error) (ok bool) {
	if path == "" {
		return true
	}
	f, err := os.Create(path)
	if err != nil {
		ui.Printf("hellhound: could not write %s report: %v\n", label, err)
		return false
	}
	err = write(f, rep)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		ui.Printf("hellhound: error encoding %s report: %v\n", label, err)
		return false
	}
	ui.Printf("hellhound: wrote %s report to %s\n", label, path)
	return true
}

// runAPIDiscovery actively probes conventional OpenAPI/Swagger and GraphQL
// locations and, if one responds with a real spec, parses it for the full
// route/field map and prints it — this is the "read the target's own
// documentation of itself" advantage over pure brute force: one hit here
// yields every route in the API, not just the one path that was guessed.
// apiProbeKind tags each request in the single combined batch below so
// responses can be routed back to the right parser after DoAll returns.
type apiProbeKind int

const (
	probeOpenAPI apiProbeKind = iota
	probeGraphQL
)

// runAPIDiscovery probes every conventional OpenAPI/Swagger and GraphQL
// location in ONE combined DoAll batch, not two sequential ones.
//
// An earlier version looped one request at a time over 9 spec paths + 5
// GraphQL paths — against a healthy target the difference is invisible,
// but against an unresponsive one, 14 sequential requests at a 10s
// timeout is 140 seconds of silent hanging well after the tool already
// printed "done" for the main scan. A first fix ran the two groups
// concurrently WITHIN each group via two separate DoAll calls — better,
// but still two sequential rounds back-to-back (confirmed by timing it
// against a real blackhole target: exactly 2x one timeout, not 1x).
// Merging both groups into a single DoAll call collapses the worst case
// to roughly one timeout, period, regardless of how the 14 paths split
// between GET spec probes and POST GraphQL probes.
func runAPIDiscovery(ctx context.Context, eng *engine.Engine, baseURL string, em *emitter) {
	total := len(discover.CommonSpecPaths) + len(discover.CommonGraphQLPaths)
	start := time.Now()
	ui.Printf("hellhound: probing %d common OpenAPI/GraphQL locations...\n", total)

	reqs := make([]engine.Request, 0, total)
	kinds := make([]apiProbeKind, 0, total)
	paths := make([]string, 0, total)

	for _, p := range discover.CommonSpecPaths {
		reqs = append(reqs, engine.Request{Method: "GET", URL: baseURL + p})
		kinds = append(kinds, probeOpenAPI)
		paths = append(paths, p)
	}
	for _, p := range discover.CommonGraphQLPaths {
		reqs = append(reqs, engine.Request{
			Method: "POST",
			URL:    baseURL + p,
			Header: map[string]string{"Content-Type": "application/json"},
			Body:   []byte(discover.GraphQLIntrospectionQuery),
			// Many servers never answer a POST to a path they do not have.
			// Waiting the full timeout for each of those wastes the run's
			// last half minute and trips auto-throttle for no reason.
			Timeout: 3 * time.Second,
		})
		kinds = append(kinds, probeGraphQL)
		paths = append(paths, p)
	}

	resps := eng.DoAll(ctx, reqs)
	o := style.Out

	for i, resp := range resps {
		p := paths[i]
		if resp.Err != nil || resp.Status != 200 || len(resp.Body) == 0 {
			continue
		}
		switch kinds[i] {
		case probeOpenAPI:
			routes, err := discover.ParseOpenAPI(resp.Body)
			if err != nil {
				if resp.Truncated {
					ui.Printf("hellhound: warning: %s looked like it might be an OpenAPI spec but was truncated at %d bytes — raise -maxbody and retry\n", p, resp.Length)
				}
				continue
			}
			if len(routes) == 0 {
				continue
			}
			if !em.text() {
				var rs []string
				for _, r := range routes {
					rs = append(rs, r.Method+" "+r.Path)
				}
				em.record("openapi", baseURL+p, map[string]any{"routes": rs})
				continue
			}
			fmt.Printf("\n%s spec found at %s — %s\n", o.Section("openapi"), o.Bold(p), o.Bold(fmt.Sprintf("%d routes declared:", len(routes))))
			for _, r := range routes {
				fmt.Printf("    %s %s\n", methodStyle(o, fmt.Sprintf("%-7s", report.Clean(r.Method))), report.Clean(r.Path))
			}
		case probeGraphQL:
			fields, err := discover.ParseGraphQLIntrospection(resp.Body)
			if err != nil {
				if resp.Truncated {
					ui.Printf("hellhound: warning: %s response was truncated at %d bytes — raise -maxbody and retry\n", p, resp.Length)
				}
				continue
			}
			if len(fields) == 0 {
				continue
			}
			if !em.text() {
				var fs []string
				for _, f := range fields {
					fs = append(fs, f.ParentType+"."+f.Field)
				}
				em.record("graphql", baseURL+p, map[string]any{"fields": fs})
				continue
			}
			fmt.Printf("\n%s introspection enabled at %s — %s\n", o.Section("graphql"), o.Bold(p), o.Bold(fmt.Sprintf("%d root fields exposed:", len(fields))))
			for _, f := range fields {
				fmt.Printf("    %s.%s\n", report.Clean(f.ParentType), report.Clean(f.Field))
			}
		}
	}
	ui.Printf("hellhound: API probing done in %s\n", time.Since(start).Round(time.Millisecond))
}

// runVHostScan probes -u with each candidate hostname as the Host header,
// looking for virtual hosts not advertised in DNS (an internal admin panel,
// a staging environment, anything else reachable on the same IP but only
// reachable by name). ffuf supports this via -H "Host: FUZZ", but leaves
// filtering the default-vhost noise to the operator; here it's calibrated
// automatically the same way path discovery is.
func runVHostScan(ctx context.Context, eng *engine.Engine, baseURL, vhostFile string, calibN int, em *emitter) {
	candidates := loadWordlistFile(vhostFile)
	if len(candidates) == 0 {
		ui.Printf("hellhound: warning: -vhosts file %s had no usable entries, skipping vhost scan\n", vhostFile)
		return
	}
	ui.Printf("\nhellhound: vhost scanning %s with %d candidate hostname(s)...\n", baseURL, len(candidates))
	results := discover.VHostScan(ctx, eng, baseURL, candidates, calibN)
	if !em.text() {
		for _, r := range results {
			em.record("vhost", "", map[string]any{"host": r.Host, "status": r.Status, "length": r.Length, "reason": r.Reason})
		}
		return
	}
	if len(results) == 0 {
		fmt.Printf("\n%s no distinct virtual hosts found (every candidate matched the default-vhost baseline)\n", style.Out.Section("vhost"))
		return
	}
	o := style.Out
	fmt.Printf("\n%s %s\n", o.Section("vhost"), o.Bold(fmt.Sprintf("%d distinct virtual host(s) found:", len(results))))
	for _, r := range results {
		fmt.Printf("    %-40s %s %s  %s\n", report.Clean(r.Host), o.Status(r.Status), o.Grey(fmt.Sprintf("len=%d", r.Length)), report.Clean(r.Reason))
	}
}

// runCrawl follows real links from the target to surface pages no wordlist
// could guess — the one job a pure fuzzer structurally can't do, and the
// gap this closes versus katana.
func runCrawl(ctx context.Context, eng *engine.Engine, baseURL string, depth, maxPages, maxSimilar int, showAssets bool, render discover.Renderer, seeds []string, em *emitter) ([]discover.CrawlResult, discover.CrawlStats) {
	start := time.Now()
	ui.Printf("\nhellhound: crawling %s for linked pages (max depth %d, max %d pages)...\n", baseURL, depth, maxPages)
	renderErrs := 0
	results, stats := discover.CrawlOpts(ctx, eng, baseURL, discover.CrawlConfig{
		MaxDepth: depth, MaxPages: maxPages, Render: render, MaxSimilar: maxSimilar, Seeds: seeds, Subdomains: crawlSubdomains, AvoidLogout: crawlAvoidLogout,
		OnRenderError: func(pageURL string, err error) {
			if renderErrs++; renderErrs <= 3 {
				ui.Printf("hellhound: warning: could not render %s: %s\n", report.Clean(pageURL), report.Clean(err.Error()))
			}
		},
	})
	if renderErrs > 3 {
		ui.Printf("hellhound: warning: %d more page(s) could not be rendered\n", renderErrs-3)
	}
	if !em.text() {
		em.crawl(results, stats.Forms)
		if em.mode == modeJSONL {
			for _, r := range stats.Routes {
				em.record("route", "", map[string]any{"route": r})
			}
			for _, c := range stats.APICalls {
				em.record("api_call", c.URL, map[string]any{"method": c.Method, "type": c.Type, "status": c.Status, "blocked": c.Blocked, "graphql": c.GraphQL})
			}
			for _, m := range stats.SourceMaps {
				em.record("source_map", m.URL, map[string]any{"sources": m.Sources, "embedded": m.Embedded, "endpoints": len(m.Endpoints)})
			}
		}
		ui.Printf("hellhound: crawl done in %s\n", time.Since(start).Round(time.Millisecond))
		return results, stats
	}
	if len(results) == 0 {
		fmt.Printf("\n%s no additional linked pages found\n", style.Out.Section("crawl"))
	} else {
		var pages []discover.CrawlResult
		assets := map[string]int{}
		nAssets := 0
		for _, r := range results {
			if kind := assetKind(r.URL); kind != "" && !showAssets {
				assets[kind]++
				nAssets++
				continue
			}
			pages = append(pages, r)
		}
		o := style.Out
		fmt.Printf("\n%s %s\n", o.Section("crawl"), o.Bold(fmt.Sprintf("%d linked page(s) found by following links:", len(pages))))
		for _, r := range pages {
			fmt.Printf("    %s %s %s\n", o.Status(r.Status), o.Grey(fmt.Sprintf("(depth %d)", r.Depth)), report.Clean(r.URL))
		}
		if nAssets > 0 {
			kinds := make([]string, 0, len(assets))
			for k := range assets {
				kinds = append(kinds, k)
			}
			sort.Strings(kinds)
			parts := make([]string, len(kinds))
			for i, k := range kinds {
				parts[i] = fmt.Sprintf("%s %d", k, assets[k])
			}
			fmt.Printf("    %s\n", style.Out.Grey(fmt.Sprintf("+ %d static asset(s) not listed (%s) — add -show-assets to list them", nAssets, strings.Join(parts, ", "))))
		}
		if len(stats.Capped) > 0 {
			pats := make([]string, 0, len(stats.Capped))
			for p := range stats.Capped {
				pats = append(pats, p)
			}
			sort.Strings(pats)
			for _, p := range pats {
				fmt.Printf("    %s\n", style.Out.Grey(fmt.Sprintf("+ %d more link(s) like %s not followed (limit %d per pattern; raise -crawl-similar to follow them)", stats.Capped[p], report.Clean(p), maxSimilar)))
			}
		}
	}
	if stats.LogoutSkipped > 0 {
		ui.Printf("hellhound: did not follow %d logout link(s), to keep the session alive\n", stats.LogoutSkipped)
	}
	printForms(stats.Forms)
	printRoutes(stats.Routes)
	printAPICalls(stats.APICalls)
	printSourceMaps(stats.SourceMaps, stats.Chunks)
	ui.Printf("hellhound: crawl done in %s\n", time.Since(start).Round(time.Millisecond))
	return results, stats
}

// methodStyle colours an HTTP method: reads green, writes yellow, DELETE red.
func methodStyle(o style.Palette, m string) string {
	switch strings.TrimSpace(strings.ToUpper(m)) {
	case "GET", "HEAD", "OPTIONS":
		return o.Green(m)
	case "POST", "PUT", "PATCH":
		return o.Yellow(m)
	case "DELETE":
		return o.Red(m)
	}
	return m
}

// printRoutes lists client-side routes found in the site's JavaScript.
func printRoutes(routes []string) {
	if len(routes) == 0 {
		return
	}
	o := style.Out
	fmt.Printf("\n%s %s %s\n", o.Section("routes"), o.Bold(fmt.Sprintf("%d client-side route(s) defined in JavaScript", len(routes))), o.Grey("(open them in a browser as /#/route or /route):"))
	shown := routes
	if len(shown) > 60 {
		shown = shown[:60]
	}
	for _, r := range shown {
		label := report.Clean(r)
		if adminRoute(r) {
			label = o.Yellow(label) + o.Grey("  ← admin / debug")
		}
		fmt.Printf("    %s\n", label)
	}
	if len(routes) > len(shown) {
		fmt.Printf("    %s\n", o.Grey(fmt.Sprintf("+ %d more in -json / -jsonl output", len(routes)-len(shown))))
	}
}

// printAPICalls lists the background requests rendered pages made.
func printAPICalls(calls []discover.BrowserRequest) {
	if len(calls) == 0 {
		return
	}
	o := style.Out
	fmt.Printf("\n%s %s\n", o.Section("browser"), o.Bold(fmt.Sprintf("%d API call(s) the rendered pages made:", len(calls))))
	shown := calls
	if len(shown) > 60 {
		shown = shown[:60]
	}
	for _, c := range shown {
		tag := c.Type
		if c.GraphQL != "" {
			tag += " GraphQL " + c.GraphQL
		}
		status := o.Grey("[---]")
		if c.Status > 0 {
			status = o.Status(c.Status)
		}
		line := fmt.Sprintf("    %s %-7s %s %s", status, c.Method, report.Clean(c.URL), o.Grey("("+tag+")"))
		if c.Blocked {
			line += o.Yellow("  ← a write: recorded, not sent")
		}
		fmt.Println(line)
	}
	if len(calls) > len(shown) {
		fmt.Printf("    %s\n", o.Grey(fmt.Sprintf("+ %d more in -json / -jsonl output", len(calls)-len(shown))))
	}
}

// printSourceMaps lists the exposed source maps read.
func printSourceMaps(maps []discover.SourceMap, chunks int) {
	o := style.Out
	if chunks > 0 {
		fmt.Printf("\n%s %s\n", o.Section("bundles"), o.Grey(fmt.Sprintf("%d lazy-loaded JavaScript chunk(s) named in the bundles were fetched and mined", chunks)))
	}
	for _, m := range maps {
		what := fmt.Sprintf("%d original file(s)", m.Sources)
		if m.Embedded {
			what += ", source code embedded"
		}
		fmt.Printf("\n%s %s %s\n", o.Section("source map"), report.Clean(m.URL), o.Grey("("+what+")"))
		for i, f := range m.Files {
			if i == 12 {
				fmt.Printf("    %s\n", o.Grey(fmt.Sprintf("+ %d more file(s) in -json output", len(m.Files)-12)))
				break
			}
			fmt.Printf("    %s\n", report.Clean(f))
		}
		if len(m.Endpoints) > 0 {
			fmt.Printf("    %s %s\n", o.Grey("endpoints in the source:"), report.Clean(strings.Join(m.Endpoints, " ")))
		}
	}
}

// adminRoute reports whether a route name suggests a privileged screen.
func adminRoute(r string) bool {
	l := strings.ToLower(r)
	for _, k := range []string{"admin", "debug", "internal", "manage", "staff", "console", "score", "secret", "config", "setting"} {
		if strings.Contains(l, k) {
			return true
		}
	}
	return false
}

// printForms lists the forms the crawl saw. They are only described: a form
// is never submitted.
func printForms(forms []discover.Form) {
	if len(forms) == 0 {
		return
	}
	o := style.Out
	fmt.Printf("\n%s %s %s\n", o.Section("forms"), o.Bold(fmt.Sprintf("%d form(s) found", len(forms))), o.Grey("(listed only, never submitted):"))
	for _, f := range forms {
		var tags []string
		if f.HasPassword {
			tags = append(tags, "password")
		}
		if f.HasFile {
			tags = append(tags, "file upload")
		}
		if f.Method == "POST" && !f.HasToken {
			tags = append(tags, "no CSRF-style field")
		}
		extra := ""
		if len(tags) > 0 {
			extra = "  " + o.Yellow("["+strings.Join(tags, ", ")+"]")
		}
		fmt.Printf("    %s %s  %s %s%s\n", methodStyle(o, fmt.Sprintf("%-4s", f.Method)), report.Clean(f.Action), o.Grey("fields:"), report.Clean(strings.Join(f.Fields, ", ")), extra)
	}
}

// assetKind classifies a static asset URL by extension ("" for pages).
func assetKind(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	ext := strings.ToLower(path.Ext(u.Path))
	switch ext {
	case ".js", ".mjs", ".map":
		return "js"
	case ".css":
		return "css"
	case ".woff", ".woff2", ".ttf", ".otf", ".eot":
		return "font"
	case ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif", ".bmp":
		return "image"
	case ".webmanifest", ".mp4", ".webm", ".mp3", ".wav":
		return "media/other"
	}
	return ""
}

func loadWordlistFile(path string) []string {
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		ui.Printf("hellhound: warning: could not read wordlist %s: %v\n", path, err)
		return nil
	}
	return parseList(data)
}

// parseList splits a list file into entries: one per line, surrounding
// whitespace and a UTF-8 byte-order mark removed, blank lines and
// #-comments skipped, duplicates dropped.
func parseList(data []byte) []string {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || seen[line] {
			continue
		}
		seen[line] = true
		out = append(out, line)
	}
	return out
}

// hostOf returns the lowercase host:port of a URL ("" if it has none).
func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Host)
}

// loadScope reads a scope file and checks that the target itself is in it —
// a scope that excludes the target would otherwise "scan" by sending nothing.
func loadScope(path, baseURL string) (*scope.Scope, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read -scope file: %v", err)
	}
	defer f.Close()
	sc, err := scope.Parse(f)
	if err != nil {
		return nil, fmt.Errorf("-scope %s: %v", path, err)
	}
	if !sc.Allows(baseURL + "/") {
		if why := sc.Blocker(baseURL + "/"); why != "" {
			return nil, fmt.Errorf("the target %s is excluded by scope rule %q in %s", baseURL, why, path)
		}
		return nil, fmt.Errorf("the target %s is not covered by any rule in %s", baseURL, path)
	}
	return sc, nil
}

// newRenderer prepares page rendering through a local headless browser
// (started on first use, one for the whole scan).
func newRenderer(browser, proxy string, insecure bool, timeout time.Duration) (*render.Chrome, error) {
	if os.Geteuid() == 0 {
		return nil, fmt.Errorf("-render cannot be used as root: Chrome's sandbox does not run as root, and rendering untrusted pages without it is unsafe — run hellhound as a normal user")
	}
	path, err := render.Find(browser)
	if err != nil {
		return nil, fmt.Errorf("-render: %v", err)
	}
	ui.Printf("hellhound: rendering pages with %s over DevTools (confined to the target host, read-only: the page's own writes are blocked)\n", path)
	return &render.Chrome{Path: path, Timeout: timeout + 20*time.Second, Proxy: proxy, Insecure: insecure, UserAgent: "hellhound/" + banner.Version + " (+authorized-testing; headless)"}, nil
}

// rendererFor adapts the browser to the crawler.
func rendererFor(c *render.Chrome) discover.Renderer {
	return func(ctx context.Context, pageURL string) (discover.Rendered, error) {
		res, err := c.Render(ctx, pageURL)
		if err != nil {
			return discover.Rendered{}, err
		}
		out := discover.Rendered{DOM: res.DOM, Links: res.Links, Routes: res.Routes}
		for _, q := range res.Requests {
			out.Requests = append(out.Requests, discover.BrowserRequest{URL: q.URL, Method: q.Method, Type: q.Type,
				Status: q.Status, Blocked: q.Blocked, GraphQL: q.GraphQL, Route: q.Route})
		}
		return out, nil
	}
}

// parseDelay reads -p: seconds, "0.5", or a range "0.5-2".
func parseDelay(s string) (time.Duration, time.Duration, error) {
	lo, hi, isRange := strings.Cut(strings.TrimSpace(s), "-")
	if !isRange {
		hi = lo
	}
	var a, b float64
	if _, err := fmt.Sscanf(strings.TrimSpace(lo), "%g", &a); err != nil {
		return 0, 0, fmt.Errorf("want seconds like 0.5 or 0.5-2 (got %q)", s)
	}
	if _, err := fmt.Sscanf(strings.TrimSpace(hi), "%g", &b); err != nil {
		return 0, 0, fmt.Errorf("want seconds like 0.5 or 0.5-2 (got %q)", s)
	}
	if a < 0 || b < a || b > 600 {
		return 0, 0, fmt.Errorf("want 0 <= min <= max <= 600 seconds (got %q)", s)
	}
	return time.Duration(a * float64(time.Second)), time.Duration(b * float64(time.Second)), nil
}
