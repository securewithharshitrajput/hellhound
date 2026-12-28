package discover

import (
	"context"
	"fmt"
	"strings"

	"github.com/securewithharshitrajput/hellhound/internal/analyze"
	"github.com/securewithharshitrajput/hellhound/internal/engine"
)

// detectCaseInsensitivity learns, once, whether the target serves the same
// resource for a path regardless of letter case. It re-requests one real
// hit with its case flipped; the same status and shape means the server
// folds case, and "/Admin", "/ADMIN" and "/admin" are one finding.
func (d *Discoverer) detectCaseInsensitivity(ctx context.Context, results []Result) {
	if d.caseTested || ctx.Err() != nil {
		return
	}
	for _, r := range results {
		if r.Status < 200 || r.Status >= 300 {
			continue
		}
		p := urlPath(r.URL)
		if strings.ContainsAny(p, "?#") {
			continue
		}
		flipped := flipCase(p)
		if flipped == p {
			continue
		}
		d.caseTested = true
		origin := strings.TrimSuffix(d.opts.BaseURL, d.basePath)
		resps := d.eng.DoAll(ctx, []engine.Request{{Method: "GET", URL: origin + flipped}})
		if len(resps) != 1 || resps[0].Err != nil || resps[0].Status != r.Status {
			return
		}
		h := analyze.SimHash(resps[0].Body, flipped, lastSeg(flipped))
		d.caseInsensitive = analyze.SimilarShape(h, r.Verdict.ClusterKey)
		if d.caseInsensitive {
			d.opts.OnWarning("/", fmt.Errorf("target treats paths case-insensitively; findings that differ only by letter case are merged"))
		}
		return
	}
}

// flipCase swaps the case of every ASCII letter in the last path segment.
func flipCase(p string) string {
	i := strings.LastIndex(p, "/") + 1
	b := []byte(p)
	for j := i; j < len(b); j++ {
		switch c := b[j]; {
		case c >= 'a' && c <= 'z':
			b[j] = c - 32
		case c >= 'A' && c <= 'Z':
			b[j] = c + 32
		}
	}
	return string(b)
}

// foldCase drops results whose URL differs only by letter case from one
// already kept (in earlier directories or earlier in this batch), keeping
// the all-lowercase spelling when the batch offers one.
func foldCase(kept, batch []Result) []Result {
	seen := make(map[string]bool, len(kept))
	for _, r := range kept {
		seen[strings.ToLower(r.URL)] = true
	}
	idx := map[string]int{}
	var out []Result
	for _, r := range batch {
		k := strings.ToLower(r.URL)
		if seen[k] {
			continue
		}
		if i, ok := idx[k]; ok {
			if r.URL == k && out[i].URL != k {
				out[i] = r
			}
			continue
		}
		idx[k] = len(out)
		out = append(out, r)
	}
	return out
}
