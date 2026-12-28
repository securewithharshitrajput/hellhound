package main

import (
	"flag"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/securewithharshitrajput/hellhound/internal/auth"
	"github.com/securewithharshitrajput/hellhound/internal/banner"
	"github.com/securewithharshitrajput/hellhound/internal/discover"
	"github.com/securewithharshitrajput/hellhound/internal/render"
	"github.com/securewithharshitrajput/hellhound/internal/scope"
	"github.com/securewithharshitrajput/hellhound/internal/style"
	"github.com/securewithharshitrajput/hellhound/internal/tech"
	"github.com/securewithharshitrajput/hellhound/internal/wordlist"
)

// options is everything a scan runs with: the flags as given, and what was
// derived and checked from them before any request is sent.
type options struct {
	// Flags.
	target, extStr, jsonOut, csvOut, sarifOut string
	concurrency, depth, calibN, maxBodyKB     int
	timeout, maxTime                          time.Duration
	insecure, noMine, noBanner, noSecurity    bool
	noTechMine, crawl, noProgress, renderJS   bool
	showAssets, noThrottle, noColor           bool
	vhostFile, proxyURL, scopeFile            string
	resumeFile, renderBin                     string
	rate, crawlDepth, crawlMax, crawlSimilar  int
	method, data, rawRequest, requestProto    string
	passive                                   bool
	passiveSources                            string
	passiveMax                                int
	replayProxy                               string
	session, subdomains                       bool
	targetList                                string
	jsonl, silent, showKnown                  bool
	explainCal, noInteractive                 bool
	authFile, authName                        string
	techRulesPath                             string
	techRules                                 *tech.Rules   // the built-in pack, plus -tech-rules
	profile                                   *auth.Profile // -auth-profile, loaded
	wordlistMode                              string
	headers                                   headerFlag
	matchCodes, filterCodes, filterSizes      string
	filterWords, filterLines                  string
	filterRegex, matchRegex                   string
	filterTime, matchTime, delay              string

	// Derived.
	args                []string // the expanded command line (for -l child processes)
	mode                string   // modeText, modeSilent or modeJSONL
	kwTmpl              discover.Template
	kwMode              bool
	baseURL             string
	wordLists           [][]string
	userWords           []string
	mcSet, fcSet, fsSet map[int]bool
	fwSet, flSet        map[int]bool
	frRe, mrRe          *regexp.Regexp
	ftRule, mtRule      *discover.TimeRule
	delayMin, delayMax  time.Duration
	exts                []string // "" plus each -ext entry
	scope               *scope.Scope
	state               *scanState
	renderer            discover.Renderer
	browser             *render.Chrome // the browser behind renderer, closed by the runner
}

// parseCLI defines and parses the flags, sets up output (colour, -silent,
// banner), hands a target list to runMany, and checks every input before
// anything is sent. exit is true when the process should end now with code
// (-version, usage, an invalid argument, a finished multi-target run).
func parseCLI(argv []string) (o *options, code int, exit bool) {
	headers := headerFlag{}
	wordlists := wordlistFlag{}
	var (
		target         = flag.String("u", "", "target base URL, e.g. http://localhost:8080")
		concurrency    = flag.Int("c", 40, "concurrent requests")
		depth          = flag.Int("depth", 2, "max recursion depth")
		calibN         = flag.Int("calibrate", 6, "calibration probes per directory")
		extStr         = flag.String("ext", "", "comma-separated extensions to try, e.g. .php,.bak,.old")
		jsonOut        = flag.String("json", "", "write the full clustered JSON report to this path")
		csvOut         = flag.String("csv", "", "write findings as CSV to this path (one row per finding)")
		sarifOut       = flag.String("sarif", "", "write findings as SARIF 2.1.0 to this path (for CI / GitHub code scanning)")
		timeout        = flag.Duration("timeout", 10*time.Second, "per-request timeout")
		insecure       = flag.Bool("k", false, "skip TLS certificate verification (only for authorized testing of a target with a self-signed/dev cert)")
		noMine         = flag.Bool("no-mine", false, "skip mining robots.txt/homepage/JS for target-derived wordlist words")
		maxBodyKB      = flag.Int("maxbody", 512, "max response body size to read, in KB (raise this if a large OpenAPI/GraphQL spec is being truncated)")
		vhostFile      = flag.String("vhosts", "", "candidate-hostnames file for virtual-host discovery against -u (one hostname per line); runs in addition to content discovery")
		proxyURL       = flag.String("x", "", "route all requests through this HTTP proxy (e.g. http://127.0.0.1:8080 for Burp/ZAP); HTTPS through Burp usually also needs -k")
		rate           = flag.Int("rate", 0, "max requests per second across all workers (0 = unlimited); use this to stay under a target's rate-based WAF/bot thresholds")
		crawl          = flag.Bool("crawl", false, "crawl real <a href> links from the target to find linked pages no wordlist could guess (same-origin, multi-hop)")
		crawlDepth     = flag.Int("crawl-depth", 3, "max link-following depth when -crawl is set")
		crawlMax       = flag.Int("crawl-max", 500, "max total pages to fetch when -crawl is set")
		noBanner       = flag.Bool("no-banner", false, "suppress the startup banner")
		noSecurity     = flag.Bool("no-security", false, "skip Tier-A security checks (sensitive files, dir listing, dangerous HTTP methods, open-redirect, info-disclosure headers)")
		noTechMine     = flag.Bool("no-tech", false, "skip tech-stack fingerprinting + tech-specific wordlist injection (WordPress/Django/Rails/Laravel/Spring/etc.)")
		matchCodes     = flag.String("mc", "", "always report these status codes, even when calibration judged them to be the not-found page (e.g. 401,403 or 500-599)")
		filterCodes    = flag.String("fc", "", "never report these status codes (e.g. 404,418 or 300-399); wins over -mc")
		filterSizes    = flag.String("fs", "", "never report responses whose body is exactly this many bytes (e.g. 0,1234)")
		filterWords    = flag.String("fw", "", "never report responses with exactly this many words (e.g. 12,3000)")
		filterLines    = flag.String("fl", "", "never report responses with exactly this many lines (e.g. 1,57)")
		filterRegex    = flag.String("fr", "", "never report responses whose body matches this regular expression (e.g. 'Access denied')")
		matchRegex     = flag.String("mr", "", "always report responses whose body matches this regular expression, even when calibration judged them to be the not-found page")
		filterTime     = flag.String("ft", "", "never report responses whose time matches, in milliseconds: \">2000\" or \"<100\"")
		matchTime      = flag.String("mt", "", "always report responses whose time matches, in milliseconds: \">2000\" (slow answers to a guessed value are how blind time-based bugs show)")
		delay          = flag.String("p", "", "pause before every request, in seconds: \"0.5\" or a random range \"0.5-2\"")
		scopeFile      = flag.String("scope", "", "scope file: hosts/paths the scan may touch and '!' exclusions; enforced on every request (see README)")
		resumeFile     = flag.String("resume", "", "state file: saved after every completed directory; if it already exists the scan continues from it instead of starting over")
		noProgress     = flag.Bool("no-progress", false, "do not draw the live progress line (it is only drawn on a terminal anyway)")
		renderJS       = flag.Bool("render", false, "with -crawl: also drive each page in a local headless Chrome/Chromium — follow links that exist only after its JavaScript ran, capture the API calls it makes (XHR, fetch, WebSocket, GraphQL) and visit its client-side routes; read-only: the page's writes are blocked")
		renderBin      = flag.String("render-browser", "", "path or name of the Chrome/Chromium binary for -render (default: auto-detect)")
		showVersion    = flag.Bool("version", false, "print the version and exit")
		maxTime        = flag.Duration("max-time", 0, "stop discovery (mining, crawl, fuzzing) after this long, e.g. 10m, then run the security checks and report; 0 = no limit")
		crawlSimilar   = flag.Int("crawl-similar", 5, "follow at most this many links per URL pattern (/products/{id}, /blog/{id}...); 0 = unlimited")
		showAssets     = flag.Bool("show-assets", false, "list every static asset (JS, CSS, fonts, images) found by -crawl instead of one summary line")
		noThrottle     = flag.Bool("no-auto-throttle", false, "do not slow down automatically when the target starts timing out")
		noColor        = flag.Bool("no-color", false, "plain output without colours (colour is only ever used on a terminal; NO_COLOR is honoured too)")
		method         = flag.String("X", "", "HTTP method for FUZZ mode (default GET, or POST when -d is set)")
		data           = flag.String("d", "", "request body for FUZZ mode, e.g. -d 'user=admin&pass=FUZZ'")
		rawRequest     = flag.String("request", "", "raw HTTP request file (e.g. saved from Burp) with FUZZ where the words go; method, headers, cookies and body are replayed as written")
		requestProto   = flag.String("request-proto", "https", "protocol for -request: https or http")
		passive        = flag.Bool("passive", false, "also collect the URLs public archives recorded for this host (Wayback Machine, Common Crawl, AlienVault OTX) and check which still answer — sends the hostname to those services")
		passiveSources = flag.String("passive-sources", "wayback,commoncrawl,otx", "archives to query with -passive")
		passiveMax     = flag.Int("passive-max", 2000, "most archived URLs to check on the live site with -passive (similar URLs are capped by -crawl-similar first)")
		replayProxy    = flag.String("replay-proxy", "", "send every hit once more through this proxy (e.g. http://127.0.0.1:8080 for Burp), so its history holds only what matters")
		session        = flag.Bool("session", false, "keep the cookies the site sets and send them back, like a browser (for sites that need a session or anti-bot cookie from the first visit)")
		subdomains     = flag.Bool("subdomains", false, "let the crawl (and -passive) follow the target's subdomains and root domain (www.example.com -> api.example.com); fuzzing stays on -u")
		targetList     = flag.String("l", "", "file with one target per line (\"-\" for stdin; piping targets into hellhound works too); each target is scanned in turn with the same options, report files get a per-target suffix")
		jsonlOut       = flag.Bool("jsonl", false, "print results to stdout as JSON lines — one object per finding, crawled URL, form, security finding and API route — for piping into other tools")
		silent         = flag.Bool("silent", false, "print only result URLs to stdout, one per line (with -jsonl: only JSON lines); no banner, log or summary — for pipelines")
		showKnown      = flag.Bool("show-known", false, "also list pages the site already publishes (sitemap, crawled links, homepage assets); by default only discoveries are listed")
		techRules      = flag.String("tech-rules", "", "extra technology rules in Wappalyzer format: a .json file, or a directory of them (with categories.json) — added to the built-in fingerprint pack")
		authFile       = flag.String("auth-profile", "", "file of named credential profiles (cookies, bearer token, basic auth, headers; see README) used by every phase — crawl, fuzzing and the -render browser — with session-expiry detection")
		authName       = flag.String("auth-name", "", "profile to use from -auth-profile (default: the only one, or [default])")
		explainCal     = flag.Bool("explain-cal", false, "explain calibration: why each finding was reported (stage, not-found baseline, page-shape distance vs the limit, word ratio or JSON key diff) and a summary of every group of responses filtered out; adds a \"calibration\" object to JSON findings")
		noInteractive  = flag.Bool("no-interactive", false, "turn off the keyboard console (p pause, +/- rate, s status, c clusters, q stop) that runs when hellhound is in a terminal")
	)
	flag.String("config", "", "config file with one \"name = value\" per line (any flag); the command line overrides it")
	flag.String("profile", "", "preset of defaults: quick, deep or gentle; a config file and the command line override it")
	flag.Var(headers, "H", `custom header, repeatable, format "Name: value" (e.g. -H "Authorization: Bearer xyz")`)
	flag.Var(&wordlists, "w", "wordlist file (one word per line), repeatable; in FUZZ mode each -w feeds one placeholder (FUZZ, FUZZ2, …), in discovery mode the files are merged with the built-in seed + target-derived words")
	wordlistMode := flag.String("mode", "", "FUZZ mode with several -w files: clusterbomb (every combination, default) or pitchfork (lists walked in lockstep)")
	args, argErr := expandArgs(flag.CommandLine, argv)
	if argErr != nil {
		ui.Printf("hellhound: %v\n", argErr)
		return nil, 2, true
	}
	flag.CommandLine.Parse(args)

	if *showVersion {
		fmt.Printf("hellhound %s\n", banner.Version)
		return nil, 0, true
	}
	o = &options{
		target: *target, extStr: *extStr, jsonOut: *jsonOut, csvOut: *csvOut, sarifOut: *sarifOut,
		concurrency: *concurrency, depth: *depth, calibN: *calibN, maxBodyKB: *maxBodyKB,
		timeout: *timeout, maxTime: *maxTime,
		insecure: *insecure, noMine: *noMine, noBanner: *noBanner, noSecurity: *noSecurity,
		noTechMine: *noTechMine, crawl: *crawl, noProgress: *noProgress, renderJS: *renderJS,
		showAssets: *showAssets, noThrottle: *noThrottle, noColor: *noColor,
		vhostFile: *vhostFile, proxyURL: *proxyURL, scopeFile: *scopeFile,
		resumeFile: *resumeFile, renderBin: *renderBin,
		rate: *rate, crawlDepth: *crawlDepth, crawlMax: *crawlMax, crawlSimilar: *crawlSimilar,
		method: *method, data: *data, rawRequest: *rawRequest, requestProto: *requestProto,
		passive: *passive, passiveSources: *passiveSources, passiveMax: *passiveMax,
		replayProxy: *replayProxy, session: *session, subdomains: *subdomains,
		targetList: *targetList, jsonl: *jsonlOut, silent: *silent, showKnown: *showKnown,
		explainCal: *explainCal, noInteractive: *noInteractive, authFile: *authFile, authName: *authName, techRulesPath: *techRules,
		wordlistMode: *wordlistMode, headers: headers, args: args,
		matchCodes: *matchCodes, filterCodes: *filterCodes, filterSizes: *filterSizes,
		filterWords: *filterWords, filterLines: *filterLines,
		filterRegex: *filterRegex, matchRegex: *matchRegex,
		filterTime: *filterTime, matchTime: *matchTime, delay: *delay,
	}

	// Colour only where a person is reading: each stream is checked on its
	// own, so "hellhound ... > findings.txt" keeps a plain file while the
	// log on the terminal stays coloured.
	style.Out.On = style.Detect(os.Stdout, o.noColor)
	style.Err.On = style.Detect(os.Stderr, o.noColor)
	ui = newConsole(style.LogWriter{W: os.Stderr, P: style.Err})
	o.mode = modeText
	switch {
	case o.jsonl:
		o.mode = modeJSONL
	case o.silent:
		o.mode = modeSilent
	}
	if o.silent || o.jsonl {
		// stdout carries only results; in -silent the log keeps only errors.
		style.Out.On = false
		if o.silent {
			ui = newConsole(silentWriter{w: os.Stderr})
			o.noBanner = true
		}
	}
	banner.Plain = !style.Err.On
	banner.Force = style.Err.On
	if !o.silent {
		banner.Print(o.noBanner)
	}

	// Several targets: from -l, or piped in on stdin.
	if o.targetList != "" || (o.target == "" && o.rawRequest == "" && stdinIsPiped()) {
		if o.targetList != "" && o.target != "" {
			ui.Println("hellhound: invalid arguments: use -u for one target or -l for a list, not both")
			return nil, 2, true
		}
		src := o.targetList
		if src == "" {
			src = "-"
		}
		targets, err := readTargets(src)
		if err != nil {
			ui.Printf("hellhound: %v\n", err)
			return nil, 2, true
		}
		switch len(targets) {
		case 0:
			ui.Println("hellhound: invalid arguments: the target list is empty")
			return nil, 2, true
		case 1:
			o.target = targets[0]
		default:
			return nil, runMany(flag.CommandLine, args, targets, o.mode), true
		}
	}

	if o.target == "" && o.rawRequest == "" {
		ui.Println("usage: hellhound -u http://target [-w wordlist.txt] [-H \"Name: value\"] [-k] [-depth 2] [-ext .bak,.old] [-json out.json]")
		ui.Println("\nFor authorized security testing only — only point this at targets you are authorized to test.")
		return nil, 2, true
	}
	if err := validateFlags(o.concurrency, o.depth, o.calibN, o.rate, o.maxBodyKB, o.crawlDepth, o.crawlMax, o.timeout); err != nil {
		ui.Printf("hellhound: %v\n", err)
		return nil, 2, true
	}
	// FUZZ anywhere (URL path or query, a header, the body) switches to
	// keyword mode: one calibrated request template instead of directory
	// discovery.
	o.kwTmpl = discover.Template{Method: strings.ToUpper(o.method), URL: o.target, Body: o.data}
	if o.rawRequest != "" {
		raw, rerr := os.ReadFile(o.rawRequest)
		if rerr == nil {
			var t discover.Template
			if t, rerr = parseRawRequest(raw, strings.ToLower(o.requestProto)); rerr == nil {
				o.kwTmpl = t
				o.target = t.URL
				for k, v := range t.Headers {
					headers[k] = v // FUZZ headers are moved back into the template below
				}
				o.kwTmpl.Headers = nil
			}
		}
		if rerr != nil {
			ui.Printf("hellhound: invalid arguments: -request %s: %v\n", o.rawRequest, rerr)
			return nil, 2, true
		}
		if !o.kwTmpl.HasKeyword() && !strings.Contains(fmt.Sprint(headers), discover.Keyword) {
			ui.Println("hellhound: invalid arguments: the -request file has no FUZZ in it — mark where the words go")
			return nil, 2, true
		}
	}
	for k, v := range headers {
		if strings.Contains(k, discover.Keyword) || strings.Contains(v, discover.Keyword) {
			if o.kwTmpl.Headers == nil {
				o.kwTmpl.Headers = map[string]string{}
			}
			o.kwTmpl.Headers[k] = v
			delete(headers, k)
		}
	}
	o.kwMode = o.kwTmpl.HasKeyword()
	if !o.kwMode && (o.method != "" || o.data != "") {
		ui.Println("hellhound: invalid arguments: -X and -d are for FUZZ mode — put FUZZ in -u, -H or -d where the words should go")
		return nil, 2, true
	}
	var err error
	if o.kwMode {
		o.baseURL, err = keywordBase(o.target)
	} else {
		o.baseURL, err = normalizeTarget(o.target)
	}
	if err != nil {
		ui.Printf("hellhound: invalid target %q: %v\n", o.target, err)
		return nil, 2, true
	}
	if err := o.checkInputs(wordlists); err != nil {
		ui.Printf("hellhound: %v\n", err)
		return nil, 2, true
	}
	return o, 0, false
}

// checkInputs reads and checks every input and output file and value
// before anything is sent: a typo in -w must not silently fall back to the
// built-in list, and an unwritable report path must not be discovered
// after the scan.
func (o *options) checkInputs(wordlists wordlistFlag) error {
	var err error
	for _, p := range wordlists {
		l, lerr := readListFile("-w", p)
		if lerr != nil && os.IsNotExist(errUnwrapPath(p)) && strings.Contains(strings.ToLower(p), "seclists") {
			lerr = fmt.Errorf("%v\n  SecLists is not installed at that path. Get it with:\n    git clone --depth 1 https://github.com/danielmiessler/SecLists ~/SecLists\n  then use e.g. -w ~/SecLists/Discovery/Web-Content/raft-medium-directories.txt", lerr)
		}
		if lerr != nil {
			err = lerr
			break
		}
		o.wordLists = append(o.wordLists, l)
		o.userWords = wordlist.Merge(o.userWords, l)
	}
	// In FUZZ mode every -w is one placeholder's wordlist, so the number of
	// files must match the placeholders the template uses. Catch the mismatch
	// here, before a scan starts, rather than silently fuzzing only some.
	if err == nil && o.kwMode {
		if o.wordlistMode == "" {
			o.wordlistMode = "clusterbomb"
		}
		slots := o.kwTmpl.KeywordSlots()
		switch {
		case o.wordlistMode != "clusterbomb" && o.wordlistMode != "pitchfork":
			err = fmt.Errorf("-mode %q is not recognised (use clusterbomb or pitchfork)", o.wordlistMode)
		case len(o.wordLists) == 0:
			err = fmt.Errorf("FUZZ mode needs a wordlist (-w file)")
		case len(o.wordLists) != slots:
			err = fmt.Errorf("the request template uses %d placeholder(s) but %d wordlist(s) were given; supply one -w per placeholder, FUZZ then FUZZ2, …", slots, len(o.wordLists))
		}
	} else if err == nil && !o.kwMode && o.wordlistMode != "" {
		err = fmt.Errorf("-mode is only for FUZZ mode (put FUZZ in -u, -H or -d where the words go)")
	}
	if err == nil {
		o.exts, err = parseExts(o.extStr)
	}
	if err == nil {
		o.techRules = tech.Default()
		if o.techRulesPath != "" {
			if err = o.techRules.Load(o.techRulesPath); err != nil {
				err = fmt.Errorf("-tech-rules: %w", err)
			}
		}
	}
	if err == nil && o.authFile != "" {
		o.profile, err = auth.Load(o.authFile, o.authName, func(w string) { ui.Line("hellhound: warning: %s", w) })
	} else if err == nil && o.authName != "" {
		err = fmt.Errorf("-auth-name needs -auth-profile")
	}
	if err == nil && o.vhostFile != "" {
		_, err = readListFile("-vhosts", o.vhostFile)
	}
	if err == nil {
		err = checkWritable(o.jsonOut, o.csvOut, o.sarifOut)
	}
	return o.checkFilters(err)
}

// checkFilters parses the -mc/-fc/-fs/-fw/-fl/-fr/-mr/-ft/-mt/-p values and
// the scope, resume and render settings. It does nothing when err is set.
func (o *options) checkFilters(err error) error {
	if err == nil {
		o.mcSet, err = parseIntSet("-mc", o.matchCodes, 100, 599)
	}
	if err == nil {
		o.fcSet, err = parseIntSet("-fc", o.filterCodes, 100, 599)
	}
	if err == nil {
		o.fsSet, err = parseIntSet("-fs", o.filterSizes, 0, 1<<31-1)
	}
	if err == nil {
		o.fwSet, err = parseIntSet("-fw", o.filterWords, 0, 1<<31-1)
	}
	if err == nil {
		o.flSet, err = parseIntSet("-fl", o.filterLines, 0, 1<<31-1)
	}
	if err == nil && o.filterRegex != "" {
		if o.frRe, err = regexp.Compile(o.filterRegex); err != nil {
			err = fmt.Errorf("-fr: invalid regular expression: %v", err)
		}
	}
	if err == nil && o.matchRegex != "" {
		if o.mrRe, err = regexp.Compile(o.matchRegex); err != nil {
			err = fmt.Errorf("-mr: invalid regular expression: %v", err)
		}
	}
	if err == nil {
		if o.ftRule, err = discover.ParseTimeRule(o.filterTime); err != nil {
			err = fmt.Errorf("-ft: %v", err)
		}
	}
	if err == nil {
		if o.mtRule, err = discover.ParseTimeRule(o.matchTime); err != nil {
			err = fmt.Errorf("-mt: %v", err)
		}
	}
	if err == nil && o.delay != "" {
		if o.delayMin, o.delayMax, err = parseDelay(o.delay); err != nil {
			err = fmt.Errorf("-p: %v", err)
		}
	}
	if err == nil && o.scopeFile != "" {
		o.scope, err = loadScope(o.scopeFile, o.baseURL)
	}
	if err == nil && o.resumeFile != "" {
		if o.state, err = loadState(o.resumeFile, o.baseURL); err == nil && o.state == nil {
			err = checkWritable(o.resumeFile)
		}
	}
	if err == nil && o.renderJS {
		if !o.crawl {
			o.crawl = true
			ui.Println("hellhound: -render implies -crawl; crawling enabled")
		}
		o.browser, err = newRenderer(o.renderBin, o.proxyURL, o.insecure, o.timeout)
		if err == nil {
			o.renderer = rendererFor(o.browser)
		}
	}
	if err == nil && o.maxTime < 0 {
		err = fmt.Errorf("-max-time must be 0 (no limit) or positive (got %s)", o.maxTime)
	}
	if err == nil && o.crawlSimilar < 0 {
		err = fmt.Errorf("-crawl-similar must be 0 (unlimited) or more (got %d)", o.crawlSimilar)
	}
	return err
}

// parseExts turns -ext into the extension list ("" first, so every word is
// also tried bare), rejecting an entry that cannot be a file extension.
func parseExts(extStr string) ([]string, error) {
	exts := []string{""}
	if extStr == "" {
		return exts, nil
	}
	for _, e := range strings.Split(extStr, ",") {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if !validExt(e) {
			return nil, fmt.Errorf("invalid -ext entry %q: an extension starts with '.' or '~' and contains only letters, digits, '.', '_', '-' and '~' (e.g. .bak,.old,~)", e)
		}
		exts = append(exts, e)
	}
	return exts, nil
}
