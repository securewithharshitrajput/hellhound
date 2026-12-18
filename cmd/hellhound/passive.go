package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/securewithharshitrajput/hellhound/internal/banner"
	"github.com/securewithharshitrajput/hellhound/internal/discover"
	"github.com/securewithharshitrajput/hellhound/internal/engine"
	"github.com/securewithharshitrajput/hellhound/internal/report"
	"github.com/securewithharshitrajput/hellhound/internal/style"
)

// runPassive asks the archives for the host's recorded URLs, checks them
// on the live site and prints the ones that still answer.
func runPassive(ctx context.Context, eng *engine.Engine, baseURL, sources string, max, perPattern int, proxy string, em *emitter) []discover.PassiveLive {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil
	}
	var list []string
	for _, s := range strings.Split(sources, ",") {
		if s = strings.TrimSpace(strings.ToLower(s)); s != "" {
			list = append(list, s)
		}
	}
	fmt.Fprintf(errw, "\nhellhound: asking %s for the URLs they recorded for %s (this sends the hostname to those services)...\n", strings.Join(list, ", "), u.Hostname())
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment}
	if proxy != "" {
		if pu, err := url.Parse(proxy); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	start := time.Now()
	host := u.Hostname()
	if crawlSubdomains {
		host = discover.RootDomain(host)
	}
	res := discover.PassiveURLs(ctx, host, discover.PassiveConfig{
		Sources: list, Client: &http.Client{Timeout: 90 * time.Second, Transport: tr},
		UserAgent: "hellhound/" + banner.Version, OTXKey: os.Getenv("OTX_API_KEY"), Subdomains: crawlSubdomains,
	})
	var parts []string
	for _, s := range list {
		if e := res.Errors[s]; e != "" {
			parts = append(parts, fmt.Sprintf("%s failed (%s)", s, e))
		} else {
			parts = append(parts, fmt.Sprintf("%s %d", s, res.PerSource[s]))
		}
	}
	fmt.Fprintf(errw, "hellhound: archives returned %d distinct URL(s): %s\n", len(res.URLs), strings.Join(parts, ", "))
	if len(res.URLs) == 0 || ctx.Err() != nil {
		return nil
	}
	fmt.Fprintf(errw, "hellhound: checking which archived URLs still answer...\n")
	live, checked := discover.CheckPassive(ctx, eng, res.URLs, perPattern, max)
	sort.Slice(live, func(i, j int) bool { return live[i].URL < live[j].URL })
	fmt.Fprintf(errw, "hellhound: passive done in %s — %d of %d checked URL(s) still answer\n", time.Since(start).Round(time.Millisecond), len(live), checked)

	if !em.text() {
		for _, p := range live {
			em.record("passive", p.URL, map[string]any{"status": p.Status, "length": p.Length})
		}
		return live
	}
	o := style.Out
	fmt.Printf("\n%s %s %s\n", o.Section("passive"), o.Bold(fmt.Sprintf("%d archived URL(s) still answer", len(live))), o.Grey(fmt.Sprintf("(of %d archived, %d checked):", len(res.URLs), checked)))
	shown := live
	if len(shown) > 80 {
		shown = shown[:80]
	}
	for _, p := range shown {
		fmt.Printf("    %s %s\n", o.Status(p.Status), report.Clean(p.URL))
	}
	if len(live) > len(shown) {
		fmt.Printf("    %s\n", o.Grey(fmt.Sprintf("+ %d more in -json / -jsonl output", len(live)-len(shown))))
	}
	return live
}
