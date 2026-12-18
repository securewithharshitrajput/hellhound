package main

import (
	"context"
	"fmt"

	"github.com/securewithharshitrajput/hellhound/internal/discover"
	"github.com/securewithharshitrajput/hellhound/internal/engine"
)

// replayHits sends each hit once more through proxy (Burp, ZAP), exactly
// as it was first sent — method, headers and body included — so the
// proxy's history holds only the requests worth a look, not the thousands
// of misses (ffuf's -replay-proxy). Crawled pages and archived URLs that
// still answer are replayed as plain GETs.
func replayHits(ctx context.Context, base engine.Config, proxy string, results []discover.Result, crawl []discover.CrawlResult, passive []discover.PassiveLive) {
	if proxy == "" || ctx.Err() != nil {
		return
	}
	cfg := base
	cfg.ProxyURL = proxy
	cfg.AutoThrottle, cfg.OnThrottle, cfg.OnRateLimit = false, nil, nil
	cfg.DelayMin, cfg.DelayMax = 0, 0
	eng, err := engine.NewErr(cfg)
	if err != nil {
		fmt.Fprintf(errw, "hellhound: warning: -replay-proxy: %v\n", err)
		return
	}
	defer eng.Close()
	seen := map[string]bool{}
	var reqs []engine.Request
	add := func(r engine.Request) {
		key := r.Method + " " + r.URL + " " + string(r.Body)
		if r.URL == "" || seen[key] {
			return
		}
		seen[key] = true
		r.Meta = nil
		reqs = append(reqs, r)
	}
	for _, r := range results {
		if r.Request.URL != "" {
			add(r.Request)
		} else {
			add(engine.Request{Method: "GET", URL: r.URL})
		}
	}
	for _, c := range crawl {
		add(engine.Request{Method: "GET", URL: c.URL})
	}
	for _, p := range passive {
		add(engine.Request{Method: "GET", URL: p.URL})
	}
	if len(reqs) == 0 {
		return
	}
	failed := 0
	for _, r := range eng.DoAll(ctx, reqs) {
		if r.Err != nil {
			failed++
		}
	}
	if failed == len(reqs) {
		fmt.Fprintf(errw, "hellhound: warning: -replay-proxy: none of the %d hit(s) got through %s — is the proxy running? (HTTPS through Burp usually also needs -k)\n", len(reqs), proxy)
		return
	}
	fmt.Fprintf(errw, "hellhound: replayed %d hit(s) through %s (%d failed)\n", len(reqs), proxy, failed)
}
