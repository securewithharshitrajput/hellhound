package discover

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/securewithharshitrajput/hellhound/internal/analyze"
	"github.com/securewithharshitrajput/hellhound/internal/engine"
)

// Keyword is the placeholder replaced by each word, as in ffuf. A template
// with several placeholders uses FUZZ, FUZZ2, FUZZ3, … where FUZZ is filled
// from the first wordlist, FUZZ2 from the second, and so on.
const Keyword = "FUZZ"

// keywordTokenRe matches FUZZ and the numbered FUZZ2, FUZZ3, … placeholders
// as whole tokens inside a template. Matching the numbered form first is what
// keeps "FUZZ2" from being mistaken for "FUZZ" followed by a literal "2".
var keywordTokenRe = regexp.MustCompile(`FUZZ[0-9]*`)

// keywordIndex maps a placeholder token to its zero-based wordlist slot:
// FUZZ -> 0, FUZZ2 -> 1, FUZZ10 -> 9. A bare or malformed token maps to slot
// 0 so text such as "FUZZY" still behaves like ffuf's substring replace.
func keywordIndex(tok string) int {
	if tok == Keyword {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimPrefix(tok, Keyword))
	if err != nil || n < 2 {
		return 0
	}
	return n - 1
}

// placeholders returns the distinct FUZZ placeholders a template uses, in
// slot order. The length of this list is how many wordlists the template
// expects.
func (t Template) placeholders() []string {
	seen := map[string]bool{}
	scan := func(s string) {
		for _, tok := range keywordTokenRe.FindAllString(s, -1) {
			seen[tok] = true
		}
	}
	scan(t.URL)
	scan(t.Body)
	for k, v := range t.Headers {
		scan(k)
		scan(v)
	}
	if len(seen) == 0 {
		return nil
	}
	slots := 0
	for tok := range seen {
		if s := keywordIndex(tok) + 1; s > slots {
			slots = s
		}
	}
	out := make([]string, slots)
	for i := range out {
		name := Keyword
		if i > 0 {
			name = Keyword + strconv.Itoa(i+1)
		}
		out[i] = name
	}
	return out
}

// KeywordSlots is the number of wordlists a template needs: one per distinct
// placeholder (a lone FUZZ is one, FUZZ + FUZZ2 is two, and so on).
func (t Template) KeywordSlots() int { return len(t.placeholders()) }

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

// expand replaces every placeholder in s with its word, encoding each word
// for the context it lands in. Replacement is single-pass over the original
// string, so a word that itself contains the text "FUZZ" can never trigger a
// second round of substitution.
func expand(s string, words []string, enc func(string) string) string {
	if !strings.Contains(s, Keyword) {
		return s
	}
	return keywordTokenRe.ReplaceAllStringFunc(s, func(tok string) string {
		i := keywordIndex(tok)
		if i >= len(words) {
			return tok
		}
		return enc(words[i])
	})
}

// build makes the request for one word in a single-wordlist template.
func (t Template) build(word string) engine.Request {
	return t.buildWords([]string{word})
}

// buildWords makes the request for one combination of words: words[0] fills
// FUZZ, words[1] fills FUZZ2, and so on. In the URL each word is encoded for
// where it lands (path or query); headers and body get it as written, as ffuf
// does, so a wordlist can carry its own encoding there.
func (t Template) buildWords(words []string) engine.Request {
	u := t.URL
	if i := strings.Index(u, "?"); i >= 0 {
		u = expand(u[:i], words, encodePath) + "?" + expand(u[i+1:], words, url.QueryEscape)
	} else {
		u = expand(u, words, encodePath)
	}
	r := engine.Request{Method: t.Method, URL: u, Meta: append([]string(nil), words...)}
	if r.Method == "" {
		r.Method = "GET"
		if t.Body != "" {
			r.Method = "POST"
		}
	}
	if len(t.Headers) > 0 {
		r.Header = make(map[string]string, len(t.Headers))
		for k, v := range t.Headers {
			r.Header[expand(k, words, rawWord)] = expand(v, words, rawWord)
		}
		if h := r.Header["Host"]; h != "" {
			r.HostOverride = h
		}
	}
	if t.Body != "" {
		r.Body = []byte(expand(t.Body, words, rawWord))
	}
	return r
}

// rawWord leaves a word untouched, for headers and bodies.
func rawWord(w string) string { return w }

// randomWords returns n distinct random tokens, one per placeholder slot, so
// calibration always sends a request with every placeholder filled.
func randomWords(n int) []string {
	if n < 1 {
		n = 1
	}
	out := make([]string, n)
	for i := range out {
		out[i] = analyze.RandomToken()
	}
	return out
}

// KeywordFuzz fuzzes one template against a single wordlist: it learns what a
// miss looks like by sending made-up words first (the same calibration as path
// discovery, including the variable-page model), then reports the words whose
// answer differs. This is ffuf's general mode with calibration that copes with
// responses that change on every request.
func KeywordFuzz(ctx context.Context, eng *engine.Engine, t Template, words []string, opts Options) ([]Result, error) {
	combos := make([][]string, len(words))
	for i, w := range words {
		combos[i] = []string{w}
	}
	gen := func(yield func([]string) bool) {
		for _, c := range combos {
			if !yield(c) {
				return
			}
		}
	}
	return keywordFuzz(ctx, eng, t, len(combos), t.KeywordSlots(), gen, opts)
}

// KeywordFuzzMulti fuzzes a template that may use several placeholders. lists
// holds one wordlist per placeholder and mode is "clusterbomb" (every
// combination) or "pitchfork" (walk the lists in lockstep). It is the
// multi-wordlist mode ffuf ships and a single-list scan is just the one-list
// case of it.
func KeywordFuzzMulti(ctx context.Context, eng *engine.Engine, t Template, lists [][]string, mode string, opts Options) ([]Result, error) {
	slots := t.KeywordSlots()
	if slots < 1 {
		slots = 1
	}
	total := comboCount(lists, mode)
	gen := func(yield func([]string) bool) {
		generateCombos(lists, mode, yield)
	}
	return keywordFuzz(ctx, eng, t, total, slots, gen, opts)
}

// comboCount is the number of requests a mode will produce, saturating
// instead of overflowing on absurdly large clusterbomb products.
func comboCount(lists [][]string, mode string) int {
	if len(lists) == 0 {
		return 0
	}
	if mode == "pitchfork" {
		n := len(lists[0])
		for _, l := range lists[1:] {
			if len(l) < n {
				n = len(l)
			}
		}
		return n
	}
	const maxInt = int(^uint(0) >> 1)
	total := 1
	for _, l := range lists {
		if len(l) == 0 {
			return 0
		}
		if total > maxInt/len(l) {
			return maxInt
		}
		total *= len(l)
	}
	return total
}

// generateCombos calls yield for each combination, in list order, until yield
// returns false. clusterbomb is the cartesian product; pitchfork pairs the
// i-th word of every list and stops at the shortest list.
func generateCombos(lists [][]string, mode string, yield func([]string) bool) {
	if len(lists) == 0 {
		return
	}
	if mode == "pitchfork" {
		n := comboCount(lists, mode)
		for i := 0; i < n; i++ {
			combo := make([]string, len(lists))
			for j, l := range lists {
				combo[j] = l[i]
			}
			if !yield(combo) {
				return
			}
		}
		return
	}
	idx := make([]int, len(lists))
	for {
		combo := make([]string, len(lists))
		for j, l := range lists {
			combo[j] = l[idx[j]]
		}
		if !yield(combo) {
			return
		}
		// Odometer increment, least-significant list first.
		k := len(idx) - 1
		for k >= 0 {
			idx[k]++
			if idx[k] < len(lists[k]) {
				break
			}
			idx[k] = 0
			k--
		}
		if k < 0 {
			return
		}
	}
}

// keywordFuzz is the shared engine. gen yields each combination of words,
// total is how many it will yield (for progress), and slots is how many
// placeholders calibration must fill.
func keywordFuzz(ctx context.Context, eng *engine.Engine, t Template, total, slots int, gen func(func([]string) bool), opts Options) ([]Result, error) {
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
			tok := randomWords(slots)
			probes[i].Token = tok[0]
			reqs[i] = t.buildWords(tok)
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

	reqs := make(chan engine.Request, 1024)
	go func() {
		defer close(reqs)
		gen(func(combo []string) bool {
			select {
			case <-ctx.Done():
				return false
			case reqs <- t.buildWords(combo):
				return true
			}
		})
	}()
	var out []Result
	sent := 0
	for resp := range eng.Run(ctx, reqs) {
		sent++
		combo, _ := resp.Req.Meta.([]string)
		// Classify redacts the candidate where a response echoes it back; a
		// path-shaped key keeps the redaction rules identical to discovery.
		label := "/" + strings.Join(combo, "/")
		v, forced := d.judge(key, label, resp)
		if opts.OnProgress != nil {
			opts.OnProgress("FUZZ", sent, total, len(out))
		}
		if !v.Interesting {
			continue
		}
		if !forced && isGenericReason(v.Reason) {
			v.Reason = describeHit("/"+strings.Join(combo, "|"), resp.Status, resp.Header.Get("Content-Type"), resp.Length, resp.RedirectTo)
		}
		v.Reason = fmt.Sprintf("FUZZ=%s — %s", strings.Join(combo, " | "), v.Reason)
		out = append(out, Result{
			Request: resp.Req,
			URL:     resp.Req.URL, Status: resp.Status, Length: resp.Length, Words: resp.Words, Lines: resp.Lines,
			ContentType: resp.Header.Get("Content-Type"), RedirectTo: resp.RedirectTo, Verdict: v,
			BodyPreview: previewOf(resp.Body, resp.Header.Get("Content-Type")), Headers: captureHeaders(resp.Header),
			path: "/" + strings.Join(combo, "/"), combo: combo, forced: forced,
		})
	}
	// Same safety net as discovery: a hit rate no real target produces means
	// the baseline stopped describing the target (it began blocking, or the
	// first sample was unlucky). Learn the miss again from a larger sample
	// and re-check every hit.
	unforced := 0
	for _, r := range out {
		if !r.forced {
			unforced++
		}
	}
	if sent > 0 && unforced >= driftMinHits && float64(unforced)/float64(sent) > driftHitRate && ctx.Err() == nil {
		more, _ := learn(max(2*opts.CalibrationN, 12))
		d.cal.Learn(key, more)
		again := make([]engine.Request, len(out))
		for i, r := range out {
			again[i] = t.buildWords(r.combo)
		}
		kept := out[:0]
		for i, resp := range eng.DoAll(ctx, again) {
			if v, forced := d.judge(key, out[i].path, resp); v.Interesting || forced || out[i].forced {
				kept = append(kept, out[i])
			}
		}
		opts.OnWarning(key, fmt.Errorf("%d of %d words looked like hits, which is implausible; learned the miss again from %d requests and re-checked every hit — %d remain", unforced, sent, len(more), len(kept)))
		out = kept
	}
	// Keep the output stable regardless of completion order, so a two-list
	// clusterbomb reads like its input rather than a shuffle.
	sort.SliceStable(out, func(i, j int) bool { return out[i].URL < out[j].URL })
	return out, nil
}
