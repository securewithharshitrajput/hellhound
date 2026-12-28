package main

import (
	"context"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/securewithharshitrajput/hellhound/internal/discover"
	"github.com/securewithharshitrajput/hellhound/internal/engine"
	"github.com/securewithharshitrajput/hellhound/internal/render"
	"github.com/securewithharshitrajput/hellhound/testsites"
)

// The whole -render pipeline against spa-deep with a real browser: every
// endpoint that only chunks, the source map or the running app reveal is
// found, and not one write reaches the server.
func TestSpaDeepRenderedCrawl(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a browser")
	}
	if _, err := render.Find(""); err != nil {
		t.Skip("no Chrome/Chromium installed")
	}
	site, h := testsites.NewSpaDeep()
	srv := httptest.NewServer(h)
	defer srv.Close()
	chrome, err := newRenderer("", "", false, 20*time.Second)
	if err != nil {
		t.Skip(err)
	}
	u, _ := url.Parse(srv.URL)
	chrome.Hosts = []string{u.Hostname()}
	defer chrome.Close()

	cfg := engine.DefaultConfig()
	cfg.Concurrency = 8
	eng := engine.New(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	results, stats := discover.CrawlOpts(ctx, eng, srv.URL, discover.CrawlConfig{MaxDepth: 3, MaxPages: 100, Render: rendererFor(chrome)})

	found := map[string]bool{}
	add := func(raw string) {
		if pu, err := url.Parse(raw); err == nil {
			found[strings.TrimRight(pu.Path, "/")] = true
		}
	}
	for _, r := range results {
		add(r.URL)
	}
	for _, a := range stats.APICalls {
		add(a.URL)
	}
	for _, m := range stats.SourceMaps {
		add(m.URL)
	}
	for path, how := range testsites.SpaDeepTruth {
		if how == "fuzz" {
			continue // found by fuzzing, not crawling
		}
		if !found[path] {
			t.Errorf("%s (%s) not found", path, how)
		}
	}
	var blocked []string
	for _, a := range stats.APICalls {
		if a.Blocked {
			blocked = append(blocked, a.Method+" "+strings.TrimPrefix(a.URL, srv.URL)+" "+a.GraphQL)
		}
	}
	if strings.Join(blocked, ",") == "" || !strings.Contains(strings.Join(blocked, ","), "POST /api/telemetry") || !strings.Contains(strings.Join(blocked, ","), "mutation") {
		t.Errorf("the page's writes must be recorded as blocked: %v\nall calls: %+v", blocked, stats.APICalls)
	}
	if n := site.Writes(); n != 0 {
		t.Errorf("%d write(s) reached the server: %v", n, site.WriteLog())
	}
	if found["/assets/router/routes"] {
		t.Error("an import specifier from the source map was crawled as a page")
	}
}
