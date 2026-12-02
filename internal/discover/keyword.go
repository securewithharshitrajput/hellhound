package discover

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/securewithharshitrajput/hellhound/internal/analyze"
	"github.com/securewithharshitrajput/hellhound/internal/engine"
)

// Keyword is the placeholder replaced by each word, as in ffuf.
const Keyword = "FUZZ"

// Template is a request with the keyword somewhere in it: the URL path or
// query, a header, or the body.
type Template struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    string
}

// HasKeyword reports whether t contains the keyword anywhere.
func (t Template) HasKeyword() bool {
	if strings.Contains(t.URL, Keyword) || strings.Contains(t.Body, Keyword) {
		return true
	}
	for k, v := range t.Headers {
		if strings.Contains(k, Keyword) || strings.Contains(v, Keyword) {
			return true
		}
	}
	return false
}

// build makes the request for one word. In the URL the word is encoded for
// where it lands (path or query); headers and body get it as written, as
// ffuf does, so a wordlist can carry its own encoding there.
func (t Template) build(word string) engine.Request {
	u := t.URL
	if i := strings.Index(u, "?"); i >= 0 {
		u = strings.ReplaceAll(u[:i], Keyword, encodePath(word)) + "?" + strings.ReplaceAll(u[i+1:], Keyword, url.QueryEscape(word))
	} else {
		u = strings.ReplaceAll(u, Keyword, encodePath(word))
	}
	r := engine.Request{Method: t.Method, URL: u, Meta: word}
	if r.Method == "" {
		r.Method = "GET"
		if t.Body != "" {
			r.Method = "POST"
		}
	}
	if len(t.Headers) > 0 {
		r.Header = make(map[string]string, len(t.Headers))
		for k, v := range t.Headers {
			r.Header[strings.ReplaceAll(k, Keyword, word)] = strings.ReplaceAll(v, Keyword, word)
		}
		if h := r.Header["Host"]; h != "" {
			r.HostOverride = h
		}
	}
	if t.Body != "" {
		r.Body = []byte(strings.ReplaceAll(t.Body, Keyword, word))
	}
	return r
}

// KeywordFuzz fuzzes one template: it learns what a miss looks like by
// sending made-up words first (the same calibration as path discovery,
// including the variable-page model), then reports the words whose answer
// differs. This is ffuf's general mode with calibration that copes with
// responses that change on every request.
func KeywordFuzz(ctx context.Context, eng *engine.Engine, t Template, words []string, opts Options) ([]Result, error) {
	if opts.CalibrationN < 2 {
		opts.CalibrationN = 6
	}
	if opts.OnWarning == nil {
		opts.OnWarning = func(string, error) {}
	}
	d := &Discoverer{eng: eng, cal: analyze.NewCalibrator(), opts: opts}
	const key = "/" // one baseline for the whole template

	learn := func(n int) ([]analyze.Probe, int) {
		probes := make([]analyze.Probe, n)
		reqs := make([]engine.Request, n)
		for i := range reqs {
			tok := analyze.RandomToken()
			probes[i].Token = tok
			reqs[i] = t.build(tok)
		}
		answered := 0
		for i, r := range eng.DoAll(ctx, reqs) {
			probes[i].Resp = r
			if r.Err == nil {
				answered++
			}
		}
		return probes, answered
	}
	probes, answered := learn(opts.CalibrationN)
	if answered < minAnswered {
		if ctx.Err() != nil {
			return nil, nil
		}
		return nil, fmt.Errorf("only %d of %d calibration requests got an answer — check the URL, method and headers", answered, len(probes))
	}
	b := d.cal.Learn(key, probes)
	if b.Unstable() {
		more, _ := learn(max(opts.CalibrationN, 6))
		d.cal.Learn(key, append(probes, more...))
		opts.OnWarning(key, fmt.Errorf("the answer to a miss changes on every request; switched to vocabulary-based filtering — a real hit that reuses the same wording may be missed"))
	}

	reqs := make(chan engine.Request, len(words))
	go func() {
		defer close(reqs)
		for _, w := range words {
			if w == "" {
				continue
			}
			select {
			case <-ctx.Done():
				return
			case reqs <- t.build(w):
			}
		}
	}()
	var out []Result
	total := 0
	for resp := range eng.Run(ctx, reqs) {
		total++
		word, _ := resp.Req.Meta.(string)
		// Classify redacts the word where a response echoes it back; a
		// path-shaped key keeps the redaction rules identical to discovery.
		v, forced := d.judge(key, "/"+word, resp)
		if opts.OnProgress != nil {
			opts.OnProgress("FUZZ", total, len(words), len(out))
		}
		if !v.Interesting {
			continue
		}
		if !forced && isGenericReason(v.Reason) {
			v.Reason = describeHit("/"+word, resp.Status, resp.Header.Get("Content-Type"), resp.Length, resp.RedirectTo)
		}
		v.Reason = fmt.Sprintf("FUZZ=%s — %s", word, v.Reason)
		out = append(out, Result{
			URL: resp.Req.URL, Status: resp.Status, Length: resp.Length, Words: resp.Words, Lines: resp.Lines,
			ContentType: resp.Header.Get("Content-Type"), RedirectTo: resp.RedirectTo, Verdict: v,
			BodyPreview: previewOf(resp.Body, resp.Header.Get("Content-Type")), Headers: captureHeaders(resp.Header),
			path: "/" + word, forced: forced,
		})
	}
	// Same safety net as discovery: a hit rate no real target produces
	// means the baseline stopped describing the target (it began blocking,
	// or the first sample was unlucky). Learn the miss again from a larger
	// sample and re-check every hit.
	unforced := 0
	for _, r := range out {
		if !r.forced {
			unforced++
		}
	}
	if total > 0 && unforced >= driftMinHits && float64(unforced)/float64(total) > driftHitRate && ctx.Err() == nil {
		more, _ := learn(max(2*opts.CalibrationN, 12))
		d.cal.Learn(key, more)
		again := make([]engine.Request, len(out))
		for i, r := range out {
			again[i] = t.build(strings.TrimPrefix(r.path, "/"))
		}
		kept := out[:0]
		for i, resp := range eng.DoAll(ctx, again) {
			if v, forced := d.judge(key, out[i].path, resp); v.Interesting || forced || out[i].forced {
				kept = append(kept, out[i])
			}
		}
		opts.OnWarning(key, fmt.Errorf("%d of %d words looked like hits, which is implausible; learned the miss again from %d requests and re-checked every hit — %d remain", unforced, total, len(more), len(kept)))
		out = kept
	}
	return out, nil
}
