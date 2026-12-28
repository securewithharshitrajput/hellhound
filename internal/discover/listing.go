package discover

import (
	"context"
	"fmt"
	"html"
	"net/url"
	"strings"

	"github.com/securewithharshitrajput/hellhound/internal/analyze"
	"github.com/securewithharshitrajput/hellhound/internal/engine"
)

// maxListed caps how many entries of one directory listing are checked.
const maxListed = 500

// readListing fetches dir's own index ("/backup/"). When it is a
// server-generated file listing, every entry is requested once and
// returned as a result, and ok is true: the wordlist pass for dir is not
// needed. Listed subdirectories come back as results too, so recursion
// continues into them.
func (d *Discoverer) readListing(ctx context.Context, dir string, depth int) ([]Result, bool) {
	if ctx.Err() != nil {
		return nil, false
	}
	index := d.opts.BaseURL + strings.TrimRight(dir, "/") + "/"
	resps := d.eng.DoAll(ctx, []engine.Request{{Method: "GET", URL: index}})
	if len(resps) != 1 || resps[0].Err != nil || resps[0].Status != 200 {
		return nil, false
	}
	if _, ok := DetectDirListing(resps[0].Body); !ok {
		return nil, false
	}
	base, err := url.Parse(index)
	if err != nil {
		return nil, false
	}
	seen := map[string]bool{}
	var reqs []engine.Request
	for _, m := range listingHrefRe.FindAllSubmatch(resps[0].Body, -1) {
		ref, err := url.Parse(strings.TrimSpace(html.UnescapeString(string(m[1]))))
		if err != nil {
			continue
		}
		u := base.ResolveReference(ref)
		u.RawQuery, u.Fragment = "", ""
		// Only entries inside this directory: not its parent, not itself,
		// not another host.
		if u.Host != base.Host || !strings.HasPrefix(u.Path, base.Path) || u.Path == base.Path || seen[u.Path] {
			continue
		}
		seen[u.Path] = true
		reqs = append(reqs, engine.Request{Method: "GET", URL: u.String(), Meta: strings.TrimPrefix(u.Path, d.basePath)})
		if len(reqs) >= maxListed {
			break
		}
	}
	var out []Result
	for _, r := range d.eng.DoAll(ctx, reqs) {
		if r.Err != nil || r.Status == 404 || r.Status == 410 {
			continue
		}
		path, _ := r.Req.Meta.(string)
		ct := r.Header.Get("Content-Type")
		out = append(out, Result{
			Request: r.Req,
			URL:     r.Req.URL, Status: r.Status, Length: r.Length, Words: r.Words, Lines: r.Lines, Depth: depth,
			ContentType: ct, RedirectTo: r.RedirectTo,
			Verdict: analyze.Verdict{Interesting: true, Reason: "listed in the directory index — " + describeHit(path, r.Status, ct, r.Length, r.RedirectTo), ClusterKey: analyze.ShapeKey(path, r.Body),
				Stage: analyze.StageListedInIndex},
			BodyPreview: previewOf(r.Body, ct), Headers: captureHeaders(r.Header), path: path,
		})
	}
	d.opts.OnWarning(dir, fmt.Errorf("this directory lists its own files (%d entries) — read them from the listing instead of guessing; wordlist pass skipped", len(reqs)))
	return out, true
}
