// Package discover orchestrates content discovery: it calibrates each base
// directory before fuzzing it (so soft-404s are filtered from the start,
// not post-hoc), then recurses into directories that look "interesting"
// (status diversity, size entropy) rather than blindly recursing into every
// hit the way a naive ffuf -recursion run would.
package discover

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/securewithharshitrajput/hellhound/internal/analyze"
	"github.com/securewithharshitrajput/hellhound/internal/engine"
)

// Options configures a discovery run.
type Options struct {
	BaseURL      string // e.g. https://target.tld
	Wordlist     []string
	CalibrationN int      // probes per directory during calibration (default 6)
	MaxDepth     int      // recursion depth cap
	Extensions   []string // appended to each word, e.g. []string{"", ".php", ".bak"}
	// OnWarning, if set, is called when scanning one directory fails (e.g.
	// a request-building error). The scan continues with the next queued
	// directory rather than aborting the whole run and discarding every
	// result already found — a single transient failure shouldn't cost you
	// everything found before it.
	OnWarning func(dir string, err error)

	// Manual overrides, applied on top of calibration (ffuf's -mc/-fc/-fs).
	// MatchCodes: every response with one of these statuses is reported even
	// when calibration judged it to be the not-found page. FilterCodes and
	// FilterSizes: responses with these statuses / exact body sizes are
	// never reported. A filter always wins over a match.
	MatchCodes  map[int]bool
	FilterCodes map[int]bool
	FilterSizes map[int]bool
	// FilterWords / FilterLines hide responses with exactly this many words
	// / lines (ffuf's -fw / -fl); FilterRegex hides responses whose body
	// matches (-fr). MatchRegex reports a response whose body matches even
	// when calibration judged it to be the not-found page (-mr). Filters
	// win over matches.
	FilterWords map[int]bool
	FilterLines map[int]bool
	FilterRegex *regexp.Regexp
	MatchRegex  *regexp.Regexp
	// FilterTime / MatchTime compare the response time (ffuf's -ft/-mt):
	// ">2000" means slower than 2s. Slow answers to a guessed value are how
	// blind time-based bugs show; MatchTime reports them even when the body
	// looks like a miss.
	FilterTime *TimeRule
	MatchTime  *TimeRule

	// Expected lists wordlist entries taken from the target itself (its
	// sitemap, robots.txt, crawled links). They are SUPPOSED to exist, so
	// their hits do not count toward the "implausibly high hit rate" check
	// that otherwise mistakes a well-mined wordlist for a blocked scan.
	Expected map[string]bool

	// Home is how the target's homepage answered before the scan (see
	// SnapshotHome). With it, a firewall that starts blocking this client
	// partway through is recognised and its block pages are not reported;
	// without it that detection is off.
	Home *HomeSnapshot

	// Session, if set, watches an authenticated scan for its session
	// expiring (see sessionguard.go).
	Session *SessionGuard

	// TrackSuppressed keeps a cluster summary of every response judged
	// uninteresting (Clusters, Promote): for -explain-cal and the
	// interactive cluster inspector.
	TrackSuppressed bool

	// OnProgress, if set, is called after every classified response with
	// the directory being scanned, how many of its candidates are done, how
	// many it has in total, and the hits so far in that directory. It is
	// called from a single goroutine and must be fast.
	OnProgress func(dir string, done, total, hits int)

	// OnCheckpoint, if set, is called each time a directory has been
	// scanned completely, with everything needed to continue the scan
	// later (see Resume) — and, with CheckpointEvery, also part-way through
	// a directory (Checkpoint.Partial set).
	OnCheckpoint func(Checkpoint)
	// CheckpointEvery, if positive, also saves progress inside a directory
	// this often, and when the scan is interrupted, so a long directory on
	// a slow or rate-limited target is not started over on resume.
	CheckpointEvery time.Duration
	// Resume, if set, continues a previous scan from its checkpoint instead
	// of starting at the base directory.
	Resume *Checkpoint
}

// Checkpoint is the resumable state of a discovery run, captured between
// directories: what is finished, what was found there, and what is still
// queued. A directory that was interrupted part-way is not in it and is
// scanned again from its start on resume.
type Checkpoint struct {
	Pending         []string       `json:"pending"`          // directories still to scan, in order
	Depths          map[string]int `json:"depths"`           // every directory seen so far -> its depth
	Results         []Result       `json:"results"`          // findings from completed directories
	DirsDone        int            `json:"dirs_done"`        // completed directory count
	CaseTested      bool           `json:"case_tested"`      // case-sensitivity already probed
	CaseInsensitive bool           `json:"case_insensitive"` // and its outcome
	// SampleFirst are queued directories that are really pages, to be given
	// the short sample pass first (see confirmDirectories).
	SampleFirst []string `json:"sample_first,omitempty"`
	// Partial is the directory at the head of Pending when it was saved
	// part-way through (periodically, or on interrupt), so a resumed scan
	// continues inside it instead of starting it again.
	Partial *PartialDir `json:"partial,omitempty"`
}

// PartialDir is the progress made inside one directory.
type PartialDir struct {
	Dir         string   `json:"dir"`
	Pass        int      `json:"pass"`    // 0: the sample pass, 1: the full wordlist pass
	Done        int      `json:"done"`    // every candidate of that pass before this index was answered
	Results     []Result `json:"results"` // findings so far in this directory
	Total       int      `json:"total"`   // responses so far (for the hit-rate checks)
	RateLimited int      `json:"rate_limited"`
	ExpectedN   int      `json:"expected"`
}

// Result is one classified discovery result, ready for reporting.
type Result struct {
	// Request is exactly what was sent (method, headers, body), so a hit
	// can be replayed through a proxy (-replay-proxy) as it was found. Not
	// saved in resume state.
	Request engine.Request `json:"-"`

	URL         string
	Status      int
	Length      int
	Words       int
	Lines       int
	Depth       int
	ContentType string
	RedirectTo  string
	Verdict     analyze.Verdict
	// BodyPreview holds up to resultBodyPreviewCap bytes of the body (first
	// chunk only), text/html responses only, used by downstream Tier-A
	// classifiers (e.g. ClassifyDirListings) that need to look at content
	// without re-fetching. Nil for non-HTML or large/empty responses.
	BodyPreview []byte
	// Headers holds the small set of response headers hellhound classifies
	// as potentially information-disclosing (Server, X-Powered-By, etc.) —
	// not the full header map, to keep Results cheap.
	Headers map[string]string
	// path is the candidate path exactly as classified (before URL
	// encoding), kept so a finding can be re-requested and re-classified.
	path string
	// combo is the set of words that produced this result in FUZZ mode
	// (words[0] filled FUZZ, words[1] filled FUZZ2, …), kept so a hit can be
	// replayed or re-checked without re-deriving it from the URL.
	combo []string
	// forced marks a result reported only because of a MatchCodes override;
	// the hit-rate safety nets neither count nor remove it.
	forced bool
	// expected marks a hit for a word taken from the target itself.
	expected bool
}

// Discoverer runs calibrated discovery over one target using a shared
// engine and calibrator (so the "not found" baseline learned for one
// directory can inform related ones if desired later).
type Discoverer struct {
	eng  *engine.Engine
	cal  *analyze.Calibrator
	opts Options
	// basePath is the path component of opts.BaseURL ("" for a target at
	// the server root). Directories are tracked relative to it.
	basePath string
	// caseTested / caseInsensitive record whether the target treats paths
	// case-insensitively (IIS, many Windows and macOS-hosted apps), learned
	// once from the first suitable hit.
	caseTested      bool
	caseInsensitive bool
	warnedUnstable  bool
	warnedCatchAll  bool
	warnedDotfiles  bool
	// sampleFirst marks queued directories that are really pages with no
	// directory evidence; they get a short sample pass first.
	sampleFirst  map[string]bool
	pagesSampled int
	// blocked records that the target's firewall blocked the scan.
	blocked bool
	// catchAll records directories whose not-found answer is a 2xx.
	catchAll map[string]bool

	suppressed suppressedRegistry
	count      counters
	sg         guardState

	// partialFn saves a checkpoint with the given in-directory progress;
	// set by Run for the directory being scanned.
	partialFn func(PartialDir)
	// resume is the saved in-directory progress to continue from.
	resume *PartialDir
}

func New(eng *engine.Engine, opts Options) *Discoverer {
	// CalibrationN and MaxDepth are deliberately NOT defaulted here when
	// zero. An earlier version did `if opts.CalibrationN == 0 { ... = 6 }`
	// (same for MaxDepth), which silently promoted an explicit, legitimate
	// "-depth 0" (scan only the root, no recursion — a perfectly normal
	// thing to ask for) up to MaxDepth=3, because Go's int zero value can't
	// distinguish "caller explicitly wants 0" from "caller left this
	// unset." Confirmed by running it: -depth 0 produced a 3-level-deep
	// scan (228 requests) instead of a root-only one (38 requests). The
	// CLI's own flag defaults (depth=2, calibrate=6 in cmd/hellhound) are
	// the actual default; every caller — CLI and tests alike — already
	// passes both fields explicitly, so 0 is always honored literally now.
	if len(opts.Extensions) == 0 {
		opts.Extensions = []string{""}
	}
	if opts.OnWarning == nil {
		opts.OnWarning = func(string, error) {}
	}
	opts.BaseURL = strings.TrimRight(opts.BaseURL, "/")
	base := strings.TrimRight(urlPath(opts.BaseURL), "/")
	return &Discoverer{
		eng:      eng,
		cal:      analyze.NewCalibrator(),
		opts:     opts,
		basePath: base,
	}
}

// Run executes discovery starting at baseDir (e.g. "/") and returns all
// findings classified as interesting, across recursion up to MaxDepth.
func (d *Discoverer) Run(ctx context.Context, baseDir string) ([]Result, error) {
	var all []Result
	queue := []string{normalizeDir(baseDir)}
	depthOf := map[string]int{normalizeDir(baseDir): 0}
	dirsDone := 0
	if cp := d.opts.Resume; cp != nil {
		queue = append([]string(nil), cp.Pending...)
		depthOf = make(map[string]int, len(cp.Depths))
		for k, v := range cp.Depths {
			depthOf[k] = v
		}
		all = append(all, cp.Results...)
		dirsDone = cp.DirsDone
		d.caseTested, d.caseInsensitive = cp.CaseTested, cp.CaseInsensitive
		for _, sf := range cp.SampleFirst {
			if d.sampleFirst == nil {
				d.sampleFirst = map[string]bool{}
			}
			d.sampleFirst[sf] = true
		}
		if cp.Partial != nil && len(queue) > 0 && queue[0] == cp.Partial.Dir {
			p := *cp.Partial
			d.resume = &p
		}
	}

	for len(queue) > 0 {
		dir := queue[0]
		depth := depthOf[dir]

		d.partialFn = func(p PartialDir) { d.checkpoint(queue, depthOf, all, dirsDone, &p) }
		results, err := d.scanDir(ctx, dir, depth)
		d.partialFn = nil
		if ctx.Err() != nil || d.sg.stopped {
			// Interrupted (or the session expired) part-way through this
			// directory: show what it found, but leave it queued; with CheckpointEvery its progress
			// was saved, so a resumed scan continues inside it.
			all = append(all, results...)
			break
		}
		queue = queue[1:]
		d.detectCaseInsensitivity(ctx, results)
		if d.caseInsensitive {
			results = foldCase(all, results)
		}
		all = append(all, results...) // keep whatever we got even if err != nil below
		if err != nil {
			d.opts.OnWarning(dir, err) // one bad directory doesn't abort the whole scan
		}

		var recurse []string
		if depth < d.opts.MaxDepth {
			recurse = d.confirmDirectories(ctx, dir, prioritizeRecursion(results), results)
		}
		for _, next := range recurse {
			// Result URLs include the target's own base path; directories
			// are relative to it, or "-u http://host/app" would recurse
			// into /app/app/...
			next = normalizeDir(strings.TrimPrefix(next, d.basePath))
			key := next
			if d.caseInsensitive {
				key = strings.ToLower(next)
			}
			if _, seen := depthOf[key]; !seen {
				depthOf[key] = depth + 1
				if key != next {
					depthOf[next] = depth + 1
				}
				queue = append(queue, next)
			}
		}
		dirsDone++
		d.checkpoint(queue, depthOf, all, dirsDone)
	}
	// Members of clusters the operator promoted while the scan ran.
	if promoted := d.suppressed.takePromoted(); len(promoted) > 0 {
		have := make(map[string]bool, len(all))
		for _, r := range all {
			have[r.URL] = true
		}
		for _, r := range promoted {
			if !have[r.URL] {
				have[r.URL] = true
				all = append(all, r)
			}
		}
	}
	return all, nil
}

// checkpoint hands the current resumable state to OnCheckpoint.
func (d *Discoverer) checkpoint(queue []string, depthOf map[string]int, all []Result, dirsDone int, partial ...*PartialDir) {
	if d.opts.OnCheckpoint == nil {
		return
	}
	depths := make(map[string]int, len(depthOf))
	for k, v := range depthOf {
		depths[k] = v
	}
	var sampleFirst []string
	for _, dir := range queue {
		if d.sampleFirst[dir] {
			sampleFirst = append(sampleFirst, dir)
		}
	}
	cp := Checkpoint{
		Pending:         append([]string(nil), queue...),
		Depths:          depths,
		Results:         append([]Result(nil), all...),
		DirsDone:        dirsDone,
		CaseTested:      d.caseTested,
		CaseInsensitive: d.caseInsensitive,
		SampleFirst:     sampleFirst,
	}
	if len(partial) > 0 {
		cp.Partial = partial[0]
	}
	d.opts.OnCheckpoint(cp)
}

// scanDir calibrates one directory, fuzzes it with the wordlist (x
// extensions), and classifies every response.
func (d *Discoverer) scanDir(ctx context.Context, dir string, depth int) ([]Result, error) {
	d.count.dir.Store(dir)
	// A directory that lists its own files needs no guessing: its index
	// names everything in it. Reading it costs one request; a wordlist pass
	// costs thousands (on a rate-limited target, minutes).
	if listed, ok := d.readListing(ctx, dir, depth); ok {
		return listed, nil
	}
	// Calibration: fire all N random-token probes CONCURRENTLY via DoAll,
	// then hand the batch to the analyzer. An earlier version called the
	// engine once per probe, sequentially, each call spinning up the
	// entire worker pool to service a single request — N network
	// round-trips back-to-back, N pool start/stop cycles, for work that
	// has no dependency between probes at all.
	probeReqs := make([]engine.Request, d.opts.CalibrationN)
	tokens := make([]string, d.opts.CalibrationN)
	for i := range probeReqs {
		tok := analyze.RandomToken()
		tokens[i] = tok
		probeReqs[i] = engine.Request{Method: "GET", URL: d.opts.BaseURL + joinDir(dir, tok)}
	}
	probeResps := d.eng.DoAll(ctx, probeReqs)
	probes := make([]analyze.Probe, len(probeResps))
	failed := 0
	var lastErr error
	for i, r := range probeResps {
		probes[i] = analyze.Probe{Token: tokens[i], Resp: r}
		if r.Err != nil {
			failed++
			lastErr = r.Err
		}
	}
	// If every single calibration probe failed (connection refused, DNS
	// failure, malformed URL, TLS error — anything that never got a real
	// HTTP response), the rest of this scan is almost certainly going to
	// silently report "0 findings" too, since every candidate request
	// will fail the exact same way and Classify treats a request error as
	// "not interesting". That looks identical to "scanned a clean target"
	// from the output alone — a real, confirmed case: pointing -u at a
	// URL missing its scheme produced a confident "0 findings, exit 0"
	// with zero indication anything was wrong. Surface it loudly instead
	// of letting a misconfigured run masquerade as a clean result.
	// Probes that failed (timeouts on a struggling target, mostly) get one
	// more chance; a directory is only scanned when enough of them got a
	// real answer to learn what "not found" looks like here.
	if failed > 0 && ctx.Err() == nil {
		var retry []engine.Request
		var idx []int
		for i, p := range probes {
			if p.Resp.Err != nil {
				retry = append(retry, probeReqs[i])
				idx = append(idx, i)
			}
		}
		for j, r := range d.eng.DoAll(ctx, retry) {
			probes[idx[j]].Resp = r
			if r.Err == nil {
				failed--
			} else {
				lastErr = r.Err
			}
		}
	}
	if answered := len(probes) - failed; answered < minAnswered && len(probes) > 0 {
		if ctx.Err() != nil {
			return nil, nil
		}
		if answered == 0 {
			return nil, fmt.Errorf("skipped: all %d calibration probes failed, so nothing here could be verified — target may be unreachable or too slow (raise -timeout, lower -c/-rate), the URL may be malformed, or TLS verification is failing (use -k only for authorized dev/staging testing): %w", len(probes), lastErr)
		}
		return nil, fmt.Errorf("skipped: only %d of %d calibration probes got an answer, too few to tell real pages from not-found ones (last error: %v)", answered, len(probes), lastErr)
	}
	// Every probe got the same 403/429/503 page: either this directory
	// really answers that way, or a firewall is refusing this client. The
	// homepage tells them apart. Learning a block page as "not found" would
	// make every real not-found answer look like a finding.
	if page, ok := uniformBlockProbes(probes); ok && ctx.Err() == nil {
		if blocked, why := d.homepageBlocked(ctx, page); blocked {
			rate := d.noteBlocked()
			return nil, fmt.Errorf("skipped: the target's firewall or bot protection is blocking this scan — unknown paths get one identical %d page (%d bytes) and %s, so nothing here can be tested; slowed down to %d request(s)/sec — if this repeats, wait a few minutes and re-run with e.g. -rate 3 -c 2", page.Status, page.Length, why, rate)
		}
	}
	b := d.cal.Learn(dir, probes)
	if b.CatchAll() {
		if d.catchAll == nil {
			d.catchAll = map[string]bool{}
		}
		d.catchAll[dir] = true
	}
	if b.Unstable() && ctx.Err() == nil {
		// The not-found responses differ from one another, so one shape
		// cannot describe them. Double the sample so the vocabulary model
		// that takes over is built from enough pages, and say so: results
		// here are filtered more aggressively and may be incomplete.
		extra := d.opts.CalibrationN
		if extra < 6 {
			extra = 6
		}
		sample := func() *analyze.Baseline {
			more := make([]engine.Request, extra)
			moreTokens := make([]string, len(more))
			for i := range more {
				moreTokens[i] = analyze.RandomToken()
				more[i] = engine.Request{Method: "GET", URL: d.opts.BaseURL + joinDir(dir, moreTokens[i])}
			}
			for i, r := range d.eng.DoAll(ctx, more) {
				probes = append(probes, analyze.Probe{Token: moreTokens[i], Resp: r})
			}
			return d.cal.Learn(dir, probes)
		}
		b = sample()
		// The vocabulary knows only the words its probes happened to show
		// (a page recommending a few random products out of many leaves
		// some unseen, and a not-found page showing two of them would read
		// as a page of its own). Keep sampling until two batches in a row
		// teach no new word — one quiet batch is too often luck while a
		// few words are still unseen — up to maxVocabBatches more batches.
		for i, quiet := 0, 0; i < maxVocabBatches && quiet < 2 && ctx.Err() == nil; i++ {
			before := b.VocabularySize()
			if b = sample(); b.VocabularySize() <= before {
				quiet++
			} else {
				quiet = 0
			}
		}
		if !d.warnedUnstable {
			d.warnedUnstable = true
			d.opts.OnWarning(dir, fmt.Errorf("this target answers unknown paths with content that changes on every request; switched to vocabulary-based filtering — a real page that reuses the same wording may be missed"))
		}
	}

	// A page with no evidence of being a directory gets a short sample pass
	// first, and the full wordlist only if the sample finds something.
	words := d.opts.Wordlist
	prog := dirProgress{dir: dir, depth: depth, pass: 1}
	startPass, skip := 0, 0
	if r := d.resume; r != nil && r.Dir == dir {
		// Continuing a directory saved part-way through.
		d.resume = nil
		prog.results = append(prog.results, r.Results...)
		prog.total, prog.rateLimited, prog.expectedN = r.Total, r.RateLimited, r.ExpectedN
		startPass, skip = r.Pass, r.Done
	}
	if sample := sampleWords(d.opts.Expected); d.sampleFirst[dir] && len(words) > 4*len(sample) {
		// Only worth it when the full list is much longer than the sample;
		// with a short list the full pass costs about the same.
		if startPass == 0 {
			prog.pass = 0
			d.fuzz(ctx, sample, &prog, skip)
			skip = 0
			if d.sg.stopped {
				return prog.results, nil
			}
			if len(prog.results) == 0 {
				d.pagesSampled++
				return nil, nil
			}
		}
		words = without(words, sample)
	}
	prog.pass = 1
	d.fuzz(ctx, words, &prog, skip)
	if d.sg.stopped {
		// The session expired: keep what was found before, and send nothing
		// more (the checks below would run unauthenticated).
		return prog.results, nil
	}
	results, total, rateLimited, expectedN := prog.results, prog.total, prog.rateLimited, prog.expectedN

	if rateLimited > 0 {
		d.opts.OnWarning(dir, fmt.Errorf("%d of %d requests were still rate-limited (429) after backing off, so those paths were not checked — re-run with a lower -rate or -c", rateLimited, total))
	}
	results = d.dropBlockPages(ctx, dir, results)
	results = d.checkDotfiles(ctx, dir, results)
	results = d.recalibrateIfDrifted(ctx, dir, results, total-expectedN)
	return results, nil
}

// dirProgress is one directory's running totals across its passes (and
// from a saved checkpoint), which in-directory checkpoints record.
type dirProgress struct {
	dir                           string
	depth, pass                   int
	results                       []Result
	total, rateLimited, expectedN int
}

// candMeta rides on each fuzz request: the candidate path and its index.
type candMeta struct {
	path string
	idx  int
}

// fuzz requests every word (x extensions) in prog.dir, starting at
// candidate skip (the ones before were answered in an earlier run), and
// adds to prog the interesting results, how many responses came back, how
// many were still rate-limited, and how many candidates came from the
// target's own words (kept out of the hit-rate alarm).
func (d *Discoverer) fuzz(ctx context.Context, words []string, prog *dirProgress, skip int) {
	dir, depth := prog.dir, prog.depth
	candidates := make([]string, 0, len(words)*len(d.opts.Extensions))
	expectedCand := map[string]bool{}
	for _, w := range words {
		isExpected := d.opts.Expected[w]
		for _, ext := range d.opts.Extensions {
			if w = strings.TrimLeft(w, "/"); w == "" {
				continue
			}
			c := joinDir(dir, w+ext)
			if isExpected && len(candidates) >= skip {
				expectedCand[c] = true
			}
			candidates = append(candidates, c)
		}
	}
	if skip > len(candidates) {
		skip = len(candidates)
	}

	// fctx also ends when the session guard stops the scan.
	parent := ctx
	ctx, stopFuzz := context.WithCancel(ctx)
	defer stopFuzz()
	reqs := make(chan engine.Request, len(candidates)-skip)
	go func() {
		defer close(reqs)
		for i := skip; i < len(candidates); i++ {
			c := candidates[i]
			select {
			case <-ctx.Done():
				return
			case reqs <- engine.Request{Method: "GET", URL: d.opts.BaseURL + encodePath(c), Meta: candMeta{c, i}}:
			}
		}
	}()

	// The done mark: every candidate before it has been answered. Requests
	// finish out of order, so it trails the newest answers by at most the
	// number in flight — the only requests a resumed scan sends again.
	done := make([]bool, len(candidates))
	mark := skip
	lastSave := time.Now()
	var results []Result
	total, rateLimited := 0, 0
	save := func() {
		if d.partialFn == nil || d.opts.OnCheckpoint == nil {
			return
		}
		d.partialFn(PartialDir{
			Dir: dir, Pass: prog.pass, Done: mark,
			Results: append(append([]Result(nil), prog.results...), results...),
			Total:   prog.total + total, RateLimited: prog.rateLimited + rateLimited,
			ExpectedN: prog.expectedN + countExpected(expectedCand, total),
		})
	}
	defer func() {
		prog.results = append(prog.results, results...)
		prog.total += total
		prog.rateLimited += rateLimited
		prog.expectedN += countExpected(expectedCand, total)
	}()

	// process counts one answered candidate and keeps it if interesting.
	process := func(resp engine.Response, v analyze.Verdict, forced bool) {
		meta, _ := resp.Req.Meta.(candMeta)
		if resp.Err == nil || ctx.Err() == nil {
			// A request cancelled by an interrupt was not answered: it does
			// not move the done mark.
			done[meta.idx] = true
			for mark < len(done) && done[mark] {
				mark++
			}
		}
		total++
		if resp.Err == nil && resp.Status == 429 {
			rateLimited++
		}
		path := meta.path
		d.count.responses.Add(1)
		if !v.Interesting && resp.Err == nil && d.opts.TrackSuppressed {
			if d.suppressed.record(dir, path, depth, resp, v) {
				// The operator promoted this cluster: report it after all.
				v.Interesting, forced = true, true
				v.Override, v.Reason = "promoted", "promoted from a suppressed cluster — "+v.Reason
			}
		}
		if v.Interesting {
			d.count.hits.Add(1)
		} else {
			d.count.suppressed.Add(1)
		}
		if d.opts.OnProgress != nil {
			hits := len(results)
			if v.Interesting {
				hits++
			}
			d.opts.OnProgress(dir, skip+total, len(candidates), hits)
		}
		if !v.Interesting {
			return
		}
		if !forced && isGenericReason(v.Reason) {
			v.Reason = describeHit(path, resp.Status, resp.Header.Get("Content-Type"), resp.Length, resp.RedirectTo)
		}
		results = append(results, Result{
			Request:     resp.Req,
			URL:         resp.Req.URL,
			Status:      resp.Status,
			Length:      resp.Length,
			Words:       resp.Words,
			Lines:       resp.Lines,
			Depth:       depth,
			ContentType: resp.Header.Get("Content-Type"),
			RedirectTo:  resp.RedirectTo,
			Verdict:     v,
			BodyPreview: previewOf(resp.Body, resp.Header.Get("Content-Type")),
			Headers:     captureHeaders(resp.Header),
			path:        path,
			forced:      forced,
			expected:    expectedCand[path],
		})
	}

	var held []heldResp
	// calm counts normal answers since the last suspect. Requests finish
	// out of order, so answers sent before an expiry keep arriving after
	// it: held responses are released only once more normal answers came
	// back than requests can be in flight.
	calm := 0
	window := d.eng.Concurrency() + 2
	if d.sg.threshold == 0 {
		d.sg.threshold = sessionStreak
	}
	// release settles held answers once the session proved fine. They are
	// asked again first (up to a bound): a session that blipped — a token
	// rotating under load — now answers normally, while a part of the site
	// that really needs another login answers the same way again.
	release := func() {
		h := held
		held = nil
		if len(h) > maxReask {
			for _, x := range h {
				process(x.resp, x.v, x.forced)
			}
			return
		}
		again := make([]engine.Request, len(h))
		for i, x := range h {
			again[i] = x.resp.Req
		}
		for _, r := range d.eng.DoAll(ctx, again) {
			meta, _ := r.Req.Meta.(candMeta)
			v, forced := d.judge(dir, meta.path, r)
			process(r, v, forced)
		}
	}
	g := d.opts.Session
	suspect := func(r engine.Response, v analyze.Verdict, forced bool) bool {
		return g != nil && r.Err == nil && !forced && v.Interesting && LooksUnauthenticated(r, g.LoginPaths)
	}
	// handleExpiry runs once a streak of suspects is long enough (or a
	// directory ends with some held). It returns false when the scan stops.
	handleExpiry := func() bool {
		switch d.confirmExpiry(ctx, dir, held) {
		case expiryFalseAlarm:
			d.sg.threshold *= 4 // the session is fine: be slower to suspect this site again
			release()
		case expiryRenewed:
			again := make([]engine.Request, len(held))
			for i, h := range held {
				again[i] = h.resp.Req
			}
			held = nil
			d.sg.renewedGen = d.eng.CredGen()
			for _, r := range d.eng.DoAll(ctx, again) {
				meta, _ := r.Req.Meta.(candMeta)
				v, forced := d.judge(dir, meta.path, r)
				if suspect(r, v, forced) {
					held = append(held, heldResp{r, v, forced})
				} else {
					process(r, v, forced)
				}
			}
		case expiryStop:
			// Held candidates stay unanswered (the done mark stops at the
			// first), so a resumed scan tests them again.
			d.sg.stopped = true
			held = nil
			stopFuzz()
			return false
		}
		return true
	}

	for resp := range d.eng.Run(ctx, reqs) {
		if d.opts.CheckpointEvery > 0 && time.Since(lastSave) >= d.opts.CheckpointEvery {
			lastSave = time.Now()
			save()
		}
		if d.sg.stopped {
			continue // answers after the session ended are not evidence
		}
		meta, _ := resp.Req.Meta.(candMeta)
		v, forced := d.judge(dir, meta.path, resp)
		if g != nil && suspect(resp, v, forced) {
			if resp.CredGen < d.sg.renewedGen { // sent with the expired credentials: send it again
				resp = d.eng.Do(ctx, resp.Req)
				if v, forced = d.judge(dir, meta.path, resp); !suspect(resp, v, forced) {
					process(resp, v, forced)
					continue
				}
			}
			held = append(held, heldResp{resp, v, forced})
			calm = 0
			if len(held) >= d.sg.threshold {
				handleExpiry()
			}
			continue
		}
		if len(held) > 0 {
			if calm++; calm > window {
				release() // the site went on answering normally: those were its real answers
			}
		}
		process(resp, v, forced)
	}
	if len(held) > 0 && !d.sg.stopped && parent.Err() == nil {
		handleExpiry() // the directory ended mid-streak: settle it now
	}
	if ctx.Err() != nil && d.opts.CheckpointEvery > 0 {
		save() // interrupted: keep exactly how far this directory got
	}
}

// minAnswered is the fewest calibration probes that must get an answer
// before a directory's results can be trusted.
const minAnswered = 2

// maxVocabBatches bounds the extra calibration batches sent while a
// changing not-found page's vocabulary still grows: at most
// maxVocabBatches*CalibrationN more requests per such directory.
const maxVocabBatches = 5
