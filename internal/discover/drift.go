package discover

import (
	"context"
	"fmt"
	"strings"

	"github.com/securewithharshitrajput/hellhound/internal/analyze"
	"github.com/securewithharshitrajput/hellhound/internal/engine"
)

const (
	// driftMinSample is how many candidates must be classified before the
	// hit-rate drift check is meaningful (too few and the ratio is noise).
	driftMinSample = 100
	// driftHitRate is the fraction of candidates classified "interesting"
	// above which we suspect the target changed behavior mid-scan (started
	// serving a bot-challenge / WAF block / wildcard page to everything).
	// Real content discovery hit rates are a fraction of a percent; 30% is
	// so far beyond plausible that it unambiguously means "the baseline
	// learned up front no longer describes what the target is returning."
	driftHitRate = 0.30
	// driftMinHits is how many hits a small scan needs before an
	// implausible hit rate triggers re-verification.
	driftMinHits = 5
)

// recalibrateIfDrifted defends against a target that changes behavior
// partway through a scan — the exact failure seen live against a
// Vercel-hosted site, where bot-mitigation escalated after the first burst
// of requests and every subsequent path returned an identical "Security
// Checkpoint" challenge page. The up-front calibration can't know about a
// change that happens later, so everything after it looks like a brand-new
// finding and the report floods.
//
// When the hit rate for a directory is implausibly high, it re-calibrates
// RIGHT NOW (fresh probes capture the target's *current* behavior) and
// drops any collected finding whose shape matches that fresh baseline —
// i.e. anything that is really just the new block/challenge page. Findings
// from before the drift that are genuinely distinct from the new baseline
// survive. It compares via stored SimHash fingerprints (Verdict.ClusterKey)
// so it needs no response bodies and sends no extra requests beyond the
// handful of fresh probes — it will not re-hammer an already-struggling
// target.
func (d *Discoverer) recalibrateIfDrifted(ctx context.Context, dir string, results []Result, total int) []Result {
	// Results kept only because of -mc, or promoted from a suppressed
	// cluster in the console, are the operator's explicit choice: set them
	// aside so they neither trip nor get removed by the checks below, and
	// add them back at the end.
	var forcedResults []Result
	if len(d.opts.MatchCodes) > 0 || d.opts.TrackSuppressed {
		organic := results[:0:0]
		for _, r := range results {
			if r.forced && (len(d.opts.MatchCodes) > 0 || r.Verdict.Override == "promoted") {
				forcedResults = append(forcedResults, r)
			} else {
				organic = append(organic, r)
			}
		}
		results = organic
	}
	if len(forcedResults) > 0 {
		return append(d.driftCheck(ctx, dir, results, total), forcedResults...)
	}
	return d.driftCheck(ctx, dir, results, total)
}

// driftCheck is the body of recalibrateIfDrifted, run on calibrated
// (non-forced) results only.
func (d *Discoverer) driftCheck(ctx context.Context, dir string, results []Result, total int) []Result {
	unexpected := 0
	for _, r := range results {
		if !r.expected {
			unexpected++
		}
	}
	if unexpected == 0 || total <= 0 || float64(unexpected)/float64(total) <= driftHitRate {
		return results
	}
	if total < driftMinSample {
		// Too few candidates for the hit rate alone to prove drift (a short,
		// curated wordlist can legitimately hit often), but enough hits to
		// be worth confirming: re-checking costs a few requests and genuine
		// findings survive it.
		if unexpected >= driftMinHits {
			return d.reverify(ctx, dir, results, total)
		}
		return results
	}

	n := d.opts.CalibrationN
	reqs := make([]engine.Request, n)
	tokens := make([]string, n)
	for i := range reqs {
		tok := analyze.RandomToken()
		tokens[i] = tok
		reqs[i] = engine.Request{Method: "GET", URL: d.opts.BaseURL + joinDir(dir, tok)}
	}
	var freshHashes []uint64
	for i, r := range d.eng.DoAll(ctx, reqs) {
		if r.Err != nil {
			continue
		}
		freshHashes = append(freshHashes, analyze.SimHash(r.Body, joinDir(dir, tokens[i]), tokens[i]))
	}
	if len(freshHashes) == 0 {
		return results // couldn't re-probe; leave results untouched
	}

	kept := results[:0]
	dropped := 0
	for _, res := range results {
		matchesNewBaseline := false
		for _, fh := range freshHashes {
			if analyze.SimilarShape(fh, res.Verdict.ClusterKey) {
				matchesNewBaseline = true
				break
			}
		}
		if matchesNewBaseline {
			dropped++
			continue
		}
		kept = append(kept, res)
	}
	if dropped > 0 {
		pct := 100 * float64(unexpected) / float64(total)
		d.opts.OnWarning(dir, fmt.Errorf("hit rate %.0f%% is implausibly high — target likely began serving a block/challenge/wildcard page mid-scan; re-calibrated and dropped %d finding(s) that match the target's new behavior", pct, dropped))
	}
	stillUnexpected := 0
	for _, r := range kept {
		if !r.expected {
			stillUnexpected++
		}
	}
	if float64(stillUnexpected)/float64(total) > driftHitRate {
		kept = d.reverify(ctx, dir, kept, total)
	}
	return kept
}

// countExpected returns how many candidates came from the target's own
// word sources; they are excluded from the hit-rate denominator.
func countExpected(expected map[string]bool, total int) int {
	if n := len(expected); n < total {
		return n
	}
	return 0
}

// reverify is the last line of defence against a flood: the hit rate is
// still implausible after dropping findings that match fresh probes, which
// means the up-front calibration did not capture how this directory
// answers unknown paths (too few probes, or pages that vary more than the
// sample showed). It learns the baseline again from a larger sample and
// re-requests every remaining finding, keeping only those that still stand
// out.
func (d *Discoverer) reverify(ctx context.Context, dir string, results []Result, total int) []Result {
	n := 2 * d.opts.CalibrationN
	if n < 12 {
		n = 12
	}
	reqs := make([]engine.Request, n)
	tokens := make([]string, n)
	for i := range reqs {
		tokens[i] = analyze.RandomToken()
		reqs[i] = engine.Request{Method: "GET", URL: d.opts.BaseURL + joinDir(dir, tokens[i])}
	}
	probes := make([]analyze.Probe, 0, n)
	for i, r := range d.eng.DoAll(ctx, reqs) {
		probes = append(probes, analyze.Probe{Token: tokens[i], Resp: r})
	}
	guessed := 0
	for _, r := range results {
		if !r.expected {
			guessed++
		}
	}
	// The fresh probes all got one block page: the firewall is refusing
	// this client now. Learning that page as "not found" would turn every
	// real not-found answer into a finding (seen live: real 404s reported
	// as 403 hits), so keep the old baseline and drop the block pages.
	if page, ok := uniformBlockProbes(probes); ok && ctx.Err() == nil {
		if blocked, why := d.homepageBlocked(ctx, page); blocked {
			kept := results[:0:0]
			for _, r := range results {
				if !sameShape(r, page) {
					kept = append(kept, r)
				}
			}
			rate := d.noteBlocked()
			d.opts.OnWarning(dir, fmt.Errorf("the target's firewall started blocking the scan (status %d, %d bytes; %s) — %d hit(s) that were its block page were removed and paths after the block were not really tested; slowing down to %d request(s)/sec after a %s pause", page.Status, page.Length, why, len(results)-len(kept), rate, blockPause))
			return kept
		}
	}
	d.cal.Learn(dir, probes)

	again := make([]engine.Request, len(results))
	for i, res := range results {
		again[i] = engine.Request{Method: "GET", URL: res.URL}
	}
	kept := results[:0]
	for i, resp := range d.eng.DoAll(ctx, again) {
		res := results[i]
		if ctx.Err() != nil {
			kept = append(kept, res) // interrupted: keep what was not re-checked
			continue
		}
		p := res.path
		if p == "" {
			p = strings.TrimPrefix(urlPath(res.URL), d.basePath)
		}
		if v, forced := d.judge(dir, p, resp); v.Interesting {
			// Report what the re-check saw, not the stale first answer: a
			// path can answer differently the second time.
			if !forced && isGenericReason(v.Reason) {
				v.Reason = describeHit(p, resp.Status, resp.Header.Get("Content-Type"), resp.Length, resp.RedirectTo)
			}
			res.Verdict = v
			res.Status, res.Length, res.Words, res.Lines = resp.Status, resp.Length, resp.Words, resp.Lines
			res.ContentType, res.RedirectTo = resp.Header.Get("Content-Type"), resp.RedirectTo
			res.BodyPreview = previewOf(resp.Body, res.ContentType)
			res.Headers = captureHeaders(resp.Header)
			kept = append(kept, res)
		}
	}
	d.opts.OnWarning(dir, fmt.Errorf("%d of %d guessed paths looked like hits, which is implausible; learned the not-found answer again from %d probes and re-checked every hit — %d remain", guessed, total, n, len(kept)))
	return kept
}
