package main

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/securewithharshitrajput/hellhound/internal/banner"
	"github.com/securewithharshitrajput/hellhound/internal/discover"
	"github.com/securewithharshitrajput/hellhound/internal/engine"
	"github.com/securewithharshitrajput/hellhound/internal/report"
	"github.com/securewithharshitrajput/hellhound/internal/tech"
	"github.com/securewithharshitrajput/hellhound/internal/wordlist"
)

// Runner runs one scan of one target, phase by phase. Each phase is a
// method, called in order by Run, and the state they hand to each other
// lives on the Runner — so a caller (the interactive console, a test) can
// run, inspect or skip phases instead of having them fixed in one function.
type Runner struct {
	o *options
	// interactive: the keyboard console runs (a terminal, not -silent).
	interactive bool
	stop        context.CancelFunc // ends the run like Ctrl+C (console q)
	phase       phaseName
	// loginCheck is the page that tells a live session from an expired
	// one (-auth-profile), and loginStart its answer at the start.
	loginCheck     string
	loginStart     engine.Response
	sessionExpired bool
	// techs are the technologies found; techNotFound the not-found answer
	// used to find them (it also tells a check's real answer from a
	// catch-all page).
	techs        []tech.Detection
	techNotFound engine.Response
	discMu       sync.Mutex // guards disc for the console goroutine
	cfg          engine.Config
	eng          *engine.Engine
	em           *emitter

	ctx     context.Context // cancelled on Ctrl+C
	scanCtx context.Context // also bounded by -max-time (discovery phases only)

	pre      engine.Response // the homepage, fetched once by Preflight
	seed     []string
	words    []string
	expected map[string]bool // words taken from the target itself
	known    map[string]bool // pages the site already publishes
	ms       discover.MineStats

	passiveLive  []discover.PassiveLive
	crawlResults []discover.CrawlResult
	crawlForms   []discover.Form
	crawlStats   discover.CrawlStats
	crawlRoutes  []string
	exts         []string
	rootSens     []discover.SecurityFinding

	disc        *discover.Discoverer
	results     []discover.Result
	interrupted bool
	// outputFailed: a -json/-csv/-sarif file could not be written (exit 1).
	outputFailed bool
	stateFailed  bool

	rep         report.JSONReport
	listed      []discover.Result
	hiddenKnown []discover.Result
}

// NewRunner builds the HTTP engine for o (scope guard, rate limits,
// throttling callbacks) and the output emitter.
func NewRunner(o *options) (*Runner, error) {
	r := &Runner{o: o, em: newEmitter(o.mode, o.baseURL), expected: map[string]bool{}, known: map[string]bool{}}
	cfg := engine.DefaultConfig()
	cfg.Concurrency = o.concurrency
	cfg.Timeout = o.timeout
	cfg.InsecureSkipVerify = o.insecure
	cfg.DefaultHeaders = r.requestHeaders(o.profile)
	cfg.MaxBodyBytes = int64(o.maxBodyKB) * 1024
	cfg.ProxyURL = o.proxyURL
	cfg.RatePerSec = o.rate
	cfg.Session = o.session
	cfg.DelayMin, cfg.DelayMax = o.delayMin, o.delayMax
	crawlSubdomains = o.subdomains
	// Every request passes this guard. Even without a scope file the scan
	// is confined to the target's own host and port: nothing a page links
	// to, redirects to or lists in a sitemap can pull requests elsewhere.
	targetHost := hostOf(o.baseURL)
	sameHost := func(rawURL string) bool { return hostOf(rawURL) == targetHost }
	if o.subdomains && !o.kwMode {
		root := discover.RootDomain(strings.Split(targetHost, ":")[0])
		sameHost = func(rawURL string) bool { return discover.InRootDomain(hostOf(rawURL), root) }
		ui.Printf("hellhound: -subdomains: the crawl may follow %s and all its subdomains (keep -scope tight on shared domains)\n", root)
	}
	if o.kwMode && strings.Contains(strings.ToLower(targetHost), "fuzz") {
		sameHost = keywordHostMatcher(targetHost)
	}
	sc := o.scope
	cfg.Allow = func(rawURL string) bool {
		return sameHost(rawURL) && sc.Allows(rawURL)
	}
	cfg.AutoThrottle = !o.noThrottle
	// Rate-limit adjustments repeat as the engine probes back up and gets
	// pushed down again; say so once, and again only if the rate keeps
	// falling well below what was announced.
	announced := 0
	cfg.OnRateLimit = func(newRate int) {
		if announced != 0 && newRate*2 > announced {
			return
		}
		announced = newRate
		ui.Line("hellhound: warning: the target is rate-limiting this scan (429); settling at about %d request(s)/sec and retrying — paths are re-checked, not skipped", newRate)
	}
	cfg.OnThrottle = func(newRate, timeouts int) {
		ui.Line("hellhound: warning: %d requests timed out within 15s — the target is struggling or throttling the scan; slowing down to %d request(s)/sec (disable with -no-auto-throttle)", timeouts, newRate)
	}
	eng, err := engine.NewErr(cfg)
	if err != nil {
		return nil, err
	}
	r.cfg, r.eng = cfg, eng
	if p := o.profile; p != nil {
		if o.session && len(p.Cookies) > 0 {
			// With -session the profile's cookies seed the jar, so the
			// target's Set-Cookie answers (a rotated session id) keep them
			// current across crawl and fuzzing.
			if u, err := url.Parse(o.baseURL); err == nil {
				eng.SetCookies(u, p.Cookies)
			}
		}
		ui.Printf("hellhound: authenticated scan with %s (from %s)\n", p.Describe(), o.authFile)
	}
	if o.browser != nil {
		o.browser.Headers = r.browserHeaders(o.profile)
		host := strings.Split(targetHost, ":")[0]
		o.browser.Hosts = []string{host}
		if o.subdomains {
			root := discover.RootDomain(host)
			o.browser.Hosts = []string{root, "*." + root}
		}
	}
	r.interactive = interactiveAllowed(o)
	ui.StartProgress(!o.noProgress, eng.Sent.Load)

	if o.proxyURL != "" {
		ui.Printf("hellhound: routing all requests through proxy %s\n", o.proxyURL)
	}
	if o.rate > 0 {
		ui.Printf("hellhound: rate limited to %d request(s)/sec\n", o.rate)
	}
	return r, nil
}

// Phase is the phase running now (for the console's status key).
func (r *Runner) Phase() string { return r.phase.get() }

// discoverer is the directory scan, once it has started (nil before).
func (r *Runner) discoverer() *discover.Discoverer {
	r.discMu.Lock()
	defer r.discMu.Unlock()
	return r.disc
}

// Engine is the runner's HTTP engine (for live controls such as SetRate).
func (r *Runner) Engine() *engine.Engine { return r.eng }

// Close releases the engine's idle connections and flushes output.
func (r *Runner) Close() {
	r.em.flush()
	r.closeBrowser()
	r.eng.Close()
}

// closeBrowser stops the rendering browser, if one was started.
func (r *Runner) closeBrowser() {
	if r.o.browser != nil {
		r.o.browser.Close()
	}
}

// Run executes every phase in order and returns the process exit code:
// 0 done, 1 target unreachable or scan error, 130 interrupted.
func (r *Runner) Run(ctx context.Context) int {
	ctx, r.stop = context.WithCancel(ctx)
	defer r.stop()
	defer r.closeBrowser() // also on a panic: no browser outlives the scan
	r.ctx = ctx
	if r.interactive {
		meter := &rateMeter{}
		con := startLiveConsole(ctx, &runnerControl{r: r, meter: meter, start: time.Now()}, meter, r.eng.Sent.Load)
		defer con.stop() // also runs on a panic: the terminal is always restored
	}
	// -max-time bounds the discovery phases only. Security checks and
	// reporting run afterwards on ctx, so a time-limited scan still ends
	// with a complete report of what it found.
	scanCtx, cancelScan := ctx, context.CancelFunc(func() {})
	if r.o.maxTime > 0 {
		scanCtx, cancelScan = context.WithTimeout(ctx, r.o.maxTime)
	}
	defer cancelScan()
	r.scanCtx = scanCtx

	if r.o.kwMode {
		return r.RunKeyword()
	}
	r.phase.set("preflight")
	if code, ok := r.Preflight(); !ok {
		return code
	}
	r.PrepareWords()
	r.phase.set("mining target words")
	r.Mine()
	r.DetectTech()
	r.phase.set("passive archives")
	r.Passive()
	r.phase.set("crawling")
	r.Crawl()
	r.Extensions()
	r.dropLogoutWords()
	r.phase.set("sensitive-file checks")
	r.RootSensitive()
	r.phase.set("directory discovery")
	if code, ok := r.Discover(); !ok {
		return code
	}
	r.Summarize()
	r.phase.set("security checks")
	r.Security()
	r.phase.set("reporting")
	r.Report()
	return r.Finish()
}

// RunKeyword runs FUZZ mode: one calibrated request template instead of
// directory discovery.
func (r *Runner) RunKeyword() int {
	o, ctx := r.o, r.ctx
	return runKeywordMode(ctx, r.eng, o.kwTmpl, o.wordLists, o.wordlistMode, discover.Options{
		CalibrationN: o.calibN, MatchCodes: o.mcSet, FilterCodes: o.fcSet, FilterSizes: o.fsSet,
		FilterWords: o.fwSet, FilterLines: o.flSet, FilterRegex: o.frRe, MatchRegex: o.mrRe, FilterTime: o.ftRule, MatchTime: o.mtRule,
		OnProgress: ui.Update,
		OnWarning: func(_ string, err error) {
			ui.Line("hellhound: warning: %s", report.Clean(err.Error()))
		},
	}, o.target, r.em, o.jsonOut, o.csvOut, o.sarifOut, func(rs []discover.Result) {
		replayHits(ctx, r.cfg, o.replayProxy, rs, nil, nil)
	})
}

// Preflight fails fast on an unreachable target. Without this every phase
// runs against nothing and the run ends with a clean-looking "0 findings",
// exit 0 — indistinguishable from a real scan of a clean target.
func (r *Runner) Preflight() (int, bool) {
	pre := r.eng.DoAll(r.ctx, []engine.Request{{Method: "GET", URL: r.o.baseURL + "/"}})
	r.pre = pre[0]
	if len(pre) == 1 && pre[0].Err != nil && r.ctx.Err() == nil {
		ui.Printf("hellhound: target is not reachable: %v\n", pre[0].Err)
		ui.Println("hellhound: nothing was scanned (check the URL, scheme and port; use -k for a self-signed certificate on an authorized dev/staging target)")
		return 1, false
	}
	r.checkLogin()
	return 0, true
}

// PrepareWords starts the wordlist from the built-in seed plus -w, or, when
// resuming, from exactly the inputs the saved scan started with (so the
// remaining directories are tested with the same candidates, and the
// preparation phases are not repeated).
func (r *Runner) PrepareWords() {
	o := r.o
	r.seed = wordlist.Merge(wordlist.Seed, o.userWords)
	r.words = r.seed
	if st := o.state; st != nil {
		r.words, o.depth, o.calibN = st.Words, st.MaxDepth, st.CalibN
		o.noMine, o.noTechMine, o.crawl = true, true, false
		cp := st.Checkpoint
		found, inside := len(cp.Results), ""
		if p := cp.Partial; p != nil {
			found += len(p.Results)
			inside = fmt.Sprintf(", continuing inside %s after %d answered request(s)", report.Clean(p.Dir), p.Total)
		}
		ui.Printf("hellhound: resuming from %s — %d director(ies) already done, %d queued%s, %d finding(s) so far (wordlist, -ext, -depth and -calibrate are taken from the saved scan)\n",
			o.resumeFile, cp.DirsDone, len(cp.Pending), inside, found)
	}
}

// markExpected records the words after has that before did not: words
// taken from the target itself (sitemap, robots.txt, links), which are
// expected to exist and so are kept out of the discoverer's "implausibly
// high hit rate" alarm.
func (r *Runner) markExpected(before, after []string) {
	had := make(map[string]bool, len(before))
	for _, w := range before {
		had[w] = true
	}
	for _, w := range after {
		if !had[w] {
			r.expected[w] = true
		}
	}
}

// Mine extends the wordlist from robots.txt, the sitemap, the homepage and
// its scripts, and records the pages the site publishes as known.
func (r *Runner) Mine() {
	o := r.o
	if o.noMine {
		return
	}
	ui.Printf("hellhound: mining robots.txt + sitemap.xml + homepage + linked JS for target-derived words...\n")
	r.words, r.ms = discover.BuildWordlistStats(r.scanCtx, r.eng, o.baseURL, r.seed)
	r.markExpected(r.seed, r.words)
	origin := o.baseURL
	if u, err := url.Parse(o.baseURL); err == nil {
		origin = u.Scheme + "://" + u.Host
	}
	for _, p := range append(append([]string(nil), r.ms.SitemapPaths...), r.ms.HomeLinks...) {
		r.known[knownKey(origin+p)] = true
	}
	if extra := len(r.words) - len(r.seed); extra > 0 {
		ui.Printf("hellhound: mined %d additional word(s) from the target itself\n", extra)
	}
	if len(r.ms.Failed) > 0 && r.scanCtx.Err() == nil {
		ui.Printf("hellhound: warning: could not read %s — the target may be blocking or throttling this client, so fewer words were mined and tech detection may miss the stack\n", strings.Join(r.ms.Failed, ", "))
	}
}

// DetectTech identifies the technologies from the start page (already
// fetched by Preflight) and one not-found answer, then adds the words of
// the stacks it found.
func (r *Runner) DetectTech() {
	if r.scanCtx.Err() != nil || r.o.noTechMine || r.o.techRules == nil {
		return
	}
	pages := []tech.Page{}
	if r.pre.Err == nil && r.pre.Status != 0 {
		pages = append(pages, tech.Page{URL: r.o.baseURL + "/", Header: r.pre.Header, Body: r.pre.Body})
	}
	nf := r.eng.Do(r.scanCtx, engine.Request{Method: "GET", URL: tech.ResolvePath(r.o.baseURL, techNotFoundPath)})
	if nf.Err == nil {
		r.techNotFound = nf
		pages = append(pages, tech.Page{URL: nf.Req.URL, Header: nf.Header, Body: nf.Body})
	}
	r.techs = r.o.techRules.Analyze(pages...)
	if n := r.o.techRules.Skipped; n > 0 && r.o.techRulesPath != "" {
		ui.Printf("hellhound: -tech-rules: %d pattern(s) skipped (look-arounds and back-references are not supported by Go regular expressions)\n", n)
	}
	if len(r.techs) == 0 {
		return
	}
	var names []string
	for _, d := range r.techs {
		n := d.String()
		if d.Confidence < techMinConfidence {
			n += " (possible)"
		}
		names = append(names, n)
	}
	ui.Printf("hellhound: detected technologies: %s\n", strings.Join(names, ", "))
	if r.o.explainCal {
		for _, d := range r.techs {
			ui.Printf("    %-22s confidence %3d%%  %s\n", d.String(), d.Confidence, report.Clean(strings.Join(d.Evidence, "; ")))
		}
	}
	if tw := r.o.techRules.Words(r.techs, techMinConfidence); len(tw) > 0 {
		before := len(r.words)
		r.words = wordlist.Merge(r.words, tw)
		if added := len(r.words) - before; added > 0 {
			ui.Printf("hellhound: injected %d tech-specific word(s)\n", added)
		}
	}
}

// Passive checks archived URLs (-passive) on the live site before the
// crawl, so the ones still answering become crawl seeds and fuzz words.
func (r *Runner) Passive() {
	o := r.o
	if o.state != nil {
		r.crawlResults = o.state.Crawl
	}
	if r.scanCtx.Err() != nil || !o.passive || o.state != nil {
		return
	}
	r.passiveLive = runPassive(r.scanCtx, r.eng, o.baseURL, o.passiveSources, o.passiveMax, o.crawlSimilar, o.proxyURL, r.em)
	pr := make([]discover.CrawlResult, len(r.passiveLive))
	for i, p := range r.passiveLive {
		pr[i] = discover.CrawlResult{URL: p.URL, Status: p.Status}
	}
	if pw := discover.WordsFromCrawl(pr); len(pw) > 0 {
		before := len(r.words)
		prev := r.words
		r.words = wordlist.Merge(r.words, pw)
		r.markExpected(prev, r.words)
		if added := len(r.words) - before; added > 0 {
			ui.Printf("hellhound: archived URLs contributed %d new fuzz word(s)\n", added)
		}
	}
}

// Crawl runs BEFORE fuzzing (when enabled) so its discoveries feed the fuzz
// wordlist: a path segment the crawler reached by following a real link
// becomes a word the fuzzer then tries in every directory. The two phases
// reinforce each other instead of running independently — and because a
// crawl-found page's segments are now fuzzed, those pages also land in the
// structured report/output files, not just the [crawl] text.
func (r *Runner) Crawl() {
	o := r.o
	crawlAvoidLogout = r.authenticated()
	if r.scanCtx.Err() == nil && o.crawl {
		seeds := append(append([]string(nil), r.ms.SitemapPaths...), r.ms.RobotsPaths...)
		for _, p := range r.passiveLive {
			seeds = append(seeds, p.URL)
		}
		var cs discover.CrawlStats
		r.crawlResults, cs = runCrawl(r.scanCtx, r.eng, o.baseURL, o.crawlDepth, o.crawlMax, o.crawlSimilar, o.showAssets, o.renderer, seeds, r.em)
		r.crawlForms, r.crawlRoutes, r.crawlStats = cs.Forms, cs.Routes, cs
		cw := discover.WordsFromCrawl(r.crawlResults)
		cw = append(cw, discover.WordsFromCrawlStats(cs)...)
		if len(cw) > 0 {
			before := len(r.words)
			prev := r.words
			r.words = wordlist.Merge(r.words, cw)
			r.markExpected(prev, r.words)
			if added := len(r.words) - before; added > 0 {
				ui.Printf("hellhound: crawl contributed %d new fuzz word(s)\n", added)
			}
		}
	}
	for _, c := range r.crawlResults {
		r.known[knownKey(c.URL)] = true
	}
}

// checkpointEvery is how often -resume saves progress inside a directory.
var checkpointEvery = 10 * time.Second

// Extensions sets the extensions to try: -ext as checked by parseCLI, or
// the saved scan's when resuming.
func (r *Runner) Extensions() {
	r.exts = r.o.exts
	if r.o.state != nil {
		r.exts = r.o.state.Extensions
	}
}

// RootSensitive runs the root sensitive-file probes before fuzzing: they
// are the most valuable checks, cost about sixty requests, and must not be
// lost if the long fuzzing phase is interrupted.
func (r *Runner) RootSensitive() {
	if !r.o.noSecurity && r.scanCtx.Err() == nil {
		r.rootSens = discover.ScanSensitive(r.scanCtx, r.eng, r.o.baseURL)
	}
}

// Discover runs calibrated content discovery and reports how it ended.
func (r *Runner) Discover() (int, bool) {
	o := r.o
	opts := discover.Options{
		BaseURL:      o.baseURL,
		Wordlist:     r.words,
		CalibrationN: o.calibN,
		MaxDepth:     o.depth,
		Extensions:   r.exts,
		MatchCodes:   o.mcSet,
		FilterCodes:  o.fcSet,
		FilterSizes:  o.fsSet,
		FilterWords:  o.fwSet,
		FilterLines:  o.flSet,
		FilterRegex:  o.frRe,
		FilterTime:   o.ftRule,
		MatchTime:    o.mtRule,
		MatchRegex:   o.mrRe,
		Expected:     r.expected,
		Home:         discover.SnapshotHome(r.pre),
		OnProgress:   ui.Update,
		// The cluster summary feeds -explain-cal and the console's
		// cluster inspector.
		TrackSuppressed: o.explainCal || r.interactive,
		OnWarning: func(dir string, err error) {
			ui.Line("hellhound: warning: scanning %s: %s (continuing)", report.Clean(dir), report.Clean(err.Error()))
		},
	}
	if o.resumeFile != "" {
		// Save progress inside long directories too, so a resumed scan
		// does not send a directory's answered requests again.
		opts.CheckpointEvery = checkpointEvery
	}
	opts.OnCheckpoint = func(cp discover.Checkpoint) {
		if cp.Partial == nil {
			ui.DirDone(len(cp.Results))
		}
		if o.resumeFile == "" || r.stateFailed {
			return
		}
		st := &scanState{Target: o.baseURL, Words: r.words, Extensions: r.exts, MaxDepth: o.depth, CalibN: o.calibN, Crawl: r.crawlResults, Checkpoint: cp}
		if err := saveState(o.resumeFile, st); err != nil {
			r.stateFailed = true
			ui.Line("hellhound: warning: could not save resume state to %s: %v (the scan continues, but cannot be resumed)", o.resumeFile, err)
		}
	}
	if o.state != nil {
		opts.Resume = &o.state.Checkpoint
	}
	if r.loginCheck != "" {
		opts.Session = &discover.SessionGuard{CheckURL: r.loginCheck, Start: r.loginStart, LoginPaths: o.profile.LoginPaths, OnExpired: r.onSessionExpired}
	}
	d := discover.New(r.eng, opts)
	r.discMu.Lock()
	r.disc = d
	r.discMu.Unlock()

	ui.Printf("hellhound: calibrating + scanning %s with %d words x %d extensions (depth=%d, concurrency=%d)\n",
		o.target, len(r.words), len(r.exts), o.depth, o.concurrency)

	start := time.Now()
	sentBefore, backoffsBefore := r.eng.Sent.Load(), r.eng.Backoffs.Load()
	results, err := r.disc.Run(r.scanCtx, "/")
	ui.Clear()
	if err != nil {
		ui.Printf("hellhound: error: %v\n", err)
		return 1, false
	}
	r.results = results
	r.sessionExpired = r.disc.SessionExpired()
	r.interrupted = r.ctx.Err() != nil || r.sessionExpired
	timedOut := !r.interrupted && r.scanCtx.Err() != nil
	if r.interrupted || timedOut {
		why := "interrupted"
		if r.sessionExpired {
			why = "stopped because the session expired"
		}
		if timedOut {
			why = fmt.Sprintf("reached -max-time %s", o.maxTime)
		}
		ui.Printf("hellhound: %s after %s, %s — showing partial results below\n",
			why, time.Since(start).Round(time.Millisecond), sentSummary(r.eng.Sent.Load()-sentBefore, r.eng.Sent.Load()))
		if o.resumeFile != "" && !r.stateFailed {
			ui.Printf("hellhound: progress is saved in %s — run the same command again to continue where it stopped\n", o.resumeFile)
		} else if o.resumeFile == "" {
			ui.Println("hellhound: tip: add -resume <file> to be able to continue an interrupted scan")
		}
		ui.Println()
	} else {
		if o.resumeFile != "" {
			os.Remove(o.resumeFile) // finished: nothing left to resume
		}
		ui.Printf("hellhound: done in %s, %s (%d backoff pauses)\n\n",
			time.Since(start).Round(time.Millisecond), sentSummary(r.eng.Sent.Load()-sentBefore, r.eng.Sent.Load()), r.eng.Backoffs.Load()-backoffsBefore)
	}
	if line := slowdownSummary(r.eng.TimeoutSlowdowns.Load(), r.eng.RateLimitSlowdowns.Load(), r.eng.BlockSlowdowns.Load(), r.eng.RatePerSec()); line != "" {
		ui.Printf("hellhound: %s\n", line)
	}

	if r.disc.Blocked() {
		ui.Println("hellhound: warning: the target's firewall blocked part of this scan, so the results below are INCOMPLETE — wait a while and re-run with a lower -rate (e.g. -rate 3 -c 2) to cover the rest")
	}
	return 0, true
}

// Summarize separates the hits that are pages the site already links to
// (unless -show-known) and builds the report.
func (r *Runner) Summarize() {
	o := r.o
	r.listed = r.results
	if !o.showKnown {
		r.listed = r.results[:0:0]
		hidden := 0
		for _, res := range r.results {
			if isKnown(r.known, r.expected, o.baseURL, res) {
				hidden++
				r.hiddenKnown = append(r.hiddenKnown, res)
				continue
			}
			r.listed = append(r.listed, res)
		}
		if hidden > 0 {
			ui.Printf("hellhound: %d hit(s) are pages or assets the site already links to (sitemap, crawl, homepage) — not listed as findings; add -show-known to include them\n", hidden)
		}
	}
	r.rep = report.Build(o.target, r.listed)
	r.rep.AddKnown(r.hiddenKnown)
	r.rep.Technologies = r.techs
	r.rep.AddCrawl(r.crawlResults, r.crawlForms)
	r.rep.Passive = r.passiveLive
	r.rep.Routes = r.crawlRoutes
	r.rep.AddCrawlStats(r.crawlStats)
	if o.explainCal {
		r.rep.AddCalibration(r.listed, r.disc.Clusters())
	}
}

// Security runs the Tier-A security phases. Each one is independent and
// skippable; the combined findings land in the same report so
// stdout/CSV/SARIF all surface them uniformly. These phases DO issue extra
// requests (sensitive probes + per-discovered-endpoint OPTIONS +
// per-redirect-param probe), so -no-security turns the whole thing off for
// a pure discovery run. Both fuzz-discovered AND crawl-discovered URLs are
// classified — a page reached only by following a link still deserves
// open-redirect/method checks and still leaks headers worth capturing.
func (r *Runner) Security() {
	if r.o.noSecurity {
		return
	}
	if r.sessionExpired {
		ui.Println("hellhound: security checks skipped: the session has expired, so they would run logged out")
		return
	}
	start := time.Now()
	allResults := append([]discover.Result{}, r.results...)
	allResults = append(allResults, discover.AsResults(r.crawlResults)...)
	found := runSecurityScans(r.ctx, r.eng, r.o.baseURL, allResults, r.rootSens, r.interrupted)
	found = append(found, discover.ClassifyForms(r.crawlForms)...)
	found = append(found, discover.ClassifySourceMaps(r.crawlStats.SourceMaps)...)
	found = append(found, r.techChecks()...)
	r.rep.SecurityFindings = report.CleanFindings(found)
	// Counted here, after the crawl's form, source-map and technology
	// findings are added and duplicates removed, so the number matches the
	// [security] list printed below it.
	ui.Printf("hellhound: security checks done in %s — %d finding(s)\n", time.Since(start).Round(time.Millisecond), len(r.rep.SecurityFindings))
}

// Report prints the findings and runs the phases that follow them (API
// spec probing, vhosts, replay to a proxy), then writes the report files.
func (r *Runner) Report() {
	o, ctx := r.o, r.ctx
	if r.em.text() {
		report.WriteSummary(os.Stdout, r.rep)
		if o.explainCal {
			report.WriteExplain(os.Stdout, r.rep)
		}
	} else {
		r.em.findings(r.rep, r.listed, r.hiddenKnown)
	}

	if ctx.Err() == nil && !r.sessionExpired {
		runAPIDiscovery(ctx, r.eng, o.baseURL, r.em)
	}

	if ctx.Err() == nil && o.vhostFile != "" {
		runVHostScan(ctx, r.eng, o.baseURL, o.vhostFile, o.calibN, r.em)
	}

	replayHits(ctx, r.cfg, o.replayProxy, r.results, r.crawlResults, r.passiveLive)

	report.SARIFVersion = banner.Version
	for _, ok := range []bool{
		writeOutput("JSON", o.jsonOut, r.rep, report.WriteJSON),
		writeOutput("CSV", o.csvOut, r.rep, report.WriteCSV),
		writeOutput("SARIF", o.sarifOut, r.rep, report.WriteSARIF),
	} {
		r.outputFailed = r.outputFailed || !ok
	}
}

// Finish reports out-of-scope requests and returns the exit code.
func (r *Runner) Finish() int {
	if n := r.eng.Blocked.Load(); n > 0 {
		ui.Printf("hellhound: %d request(s) were not sent because they fell outside the allowed scope\n", n)
	}
	if r.outputFailed {
		return 1 // a report file the operator asked for was not written
	}
	if r.sessionExpired {
		return 3 // stopped: the session expired (progress kept with -resume)
	}
	if r.interrupted {
		// Partial results were printed and written, but the scan did not
		// finish: exit like any interrupted program so scripts and CI do
		// not mistake it for a completed run.
		return 130
	}
	return 0
}

// sentSummary describes the requests a phase sent. The engine counts every
// request of the run (mining, crawl, scan), so a phase that took one second
// would otherwise appear to have sent the whole run's requests in it.
func sentSummary(phase, total int64) string {
	if phase == total {
		return fmt.Sprintf("sent %d requests", phase)
	}
	return fmt.Sprintf("sent %d requests, %d in the whole run", phase, total)
}

// slowdownSummary says how often and why the scan slowed itself down, or ""
// when it never did. rate is the request rate the scan finished at.
func slowdownSummary(timeouts, rateLimits, blocks int64, rate int) string {
	type cause struct {
		n   int64
		why string
	}
	var causes []cause
	for _, c := range []cause{
		{timeouts, "the target was timing out"},
		{rateLimits, "the target answered 429 Too Many Requests"},
		{blocks, "the target's firewall was blocking requests"},
	} {
		if c.n > 0 {
			causes = append(causes, c)
		}
	}
	if len(causes) == 0 {
		return ""
	}
	total := int64(0)
	parts := make([]string, len(causes))
	for i, c := range causes {
		total += c.n
		parts[i] = fmt.Sprintf("%d because %s", c.n, c.why)
	}
	why := "because " + causes[0].why
	if len(causes) > 1 {
		why = "(" + strings.Join(parts, ", ") + ")"
	}
	return fmt.Sprintf("slowed down %d time(s) %s; finished at %d request(s)/sec", total, why, rate)
}
