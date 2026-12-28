package discover

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/securewithharshitrajput/hellhound/internal/engine"
)

// childWords are the names most often found inside a web directory. A page
// with no evidence of being a directory is tested with these (plus the
// target's own words) before it is given a full wordlist pass.
var childWords = []string{
	"users", "user", "admin", "api", "login", "logout", "config", "settings", "edit", "new", "create",
	"delete", "list", "view", "show", "search", "upload", "uploads", "files", "file", "images", "img",
	"css", "js", "static", "assets", "data", "export", "import", "backup", "backups", "logs", "log",
	"debug", "test", "dev", "old", "tmp", "private", "internal", "v1", "v2", "docs", "help", "status",
	"health", "metrics", "reports", "report", "dashboard", "account", "accounts", "profile", "orders",
	"order", "products", "items", "cart", "checkout", "payments", "invoices", "billing", "manage",
	"manager", "panel", "console", "system", "tools", "setup", "install", "update", "db", "sql", "dump",
	".git/HEAD", ".env", "config.php", "index.php", "index.html", "home", "main", "auth", "oauth",
	"token", "session", "password", "reset", "register", "signup", "members", "staff", "roles",
	"permissions", "groups", "audit", "events", "notifications", "messages", "mail", "download",
	"downloads", "media", "public", "secure", "secret", "info", "stats", "graphql", "swagger.json",
}

// sampleWords is childWords plus the target's own words (sitemap, robots,
// crawl), which name what really exists on this site.
func sampleWords(expected map[string]bool) []string {
	out := append([]string(nil), childWords...)
	seen := make(map[string]bool, len(out))
	for _, w := range out {
		seen[w] = true
	}
	extra := make([]string, 0, len(expected))
	for w := range expected {
		if !seen[w] && !strings.Contains(w, "/") {
			extra = append(extra, w)
		}
	}
	sort.Strings(extra)
	if len(extra) > 200 {
		extra = extra[:200]
	}
	return append(out, extra...)
}

// without returns words minus the ones in drop.
func without(words, drop []string) []string {
	skip := make(map[string]bool, len(drop))
	for _, w := range drop {
		skip[w] = true
	}
	out := make([]string, 0, len(words))
	for _, w := range words {
		if !skip[w] {
			out = append(out, w)
		}
	}
	return out
}

// confirmDirectories keeps only the recursion candidates that really are
// directories, so a full wordlist pass is never spent inside an ordinary
// page. ffuf recurses only on a "/x" -> "/x/" redirect; that misses
// directories served without one (Express, many frameworks), so a page
// answered with 200 gets one extra request instead: its slash form "/x/".
//
//   - "/x" redirected to "/x/": a directory (no request needed)
//   - "/x/" answers 404/410, or fails: a page, not a directory
//   - "/x/" redirects back to "/x" (strips the slash): a framework route
//   - "/x/" looks like this directory's own not-found answer (a soft-404
//     page, a single-page-app shell): not a directory
//   - anything else ("/x/" is its own page or a listing): a directory
//
// Measured on the benchmark's classic site, this removes the passes inside
// /login and /server-status (two of seven, ~9,600 requests) and, on the
// soft-404 site, the pass inside /admin that produced its false positives.
func (d *Discoverer) confirmDirectories(ctx context.Context, dir string, candidates []string, results []Result) []string {
	if len(candidates) == 0 || ctx.Err() != nil {
		return candidates
	}
	byPath := make(map[string]Result, len(results))
	for _, r := range results {
		byPath[urlPath(r.URL)] = r
	}
	origin := strings.TrimSuffix(d.opts.BaseURL, d.basePath)
	var keep, probe []string
	for _, c := range candidates {
		if r, ok := byPath[c]; ok && r.Status >= 300 && r.Status < 400 {
			keep = append(keep, c) // looksLikeDirectory already required a slash redirect
			continue
		}
		probe = append(probe, c)
	}
	if len(probe) == 0 {
		return keep
	}
	reqs := make([]engine.Request, len(probe))
	for i, c := range probe {
		reqs[i] = engine.Request{Method: "GET", URL: origin + strings.TrimRight(c, "/") + "/"}
	}
	routes := 0
	for i, r := range d.eng.DoAll(ctx, reqs) {
		c := strings.TrimRight(probe[i], "/")
		switch {
		case r.Status >= 300 && r.Status < 400 && strings.TrimRight(pathOnly(r.RedirectTo), "/") == c && !strings.HasSuffix(pathOnly(r.RedirectTo), "/"):
			routes++
			continue
		}
		rel := strings.TrimPrefix(c, d.basePath) + "/"
		if v, _ := d.judge(dir, rel, r); r.Err != nil || !v.Interesting {
			// No sign of a directory: "/x/" is a not-found answer. A page can
			// still have children (Flask, Go's ServeMux: "/admin" is a page,
			// "/admin/" a 404, "/admin/users" real), so it gets a short
			// sample pass instead of being skipped or fully scanned.
			if d.sampleFirst == nil {
				d.sampleFirst = map[string]bool{}
			}
			d.sampleFirst[normalizeDir(strings.TrimPrefix(c, d.basePath))] = true
		}
		keep = append(keep, probe[i])
	}
	if routes > 0 && d.catchAll[dir] && !d.warnedCatchAll {
		d.warnedCatchAll = true
		d.opts.OnWarning(dir, fmt.Errorf("this site answers unknown paths with a success page and its pages strip a trailing slash (framework routes, typical of single-page apps such as Next.js) — %d such page(s) were not scanned as directories", routes))
	}
	return keep
}

// prioritizeRecursion decides which hits are worth recursing into. Rather
// than recursing into everything (ffuf's -recursion default), we only queue
// paths that look like real browsable directories.
func prioritizeRecursion(results []Result) []string {
	var dirs []string
	for _, r := range results {
		if r.Status < 200 || r.Status >= 400 {
			continue
		}
		if !looksLikeDirectory(r) {
			continue
		}
		dirs = append(dirs, urlPath(r.URL))
	}
	return dedupe(dirs)
}

// looksLikeDirectory filters out hits that are clearly leaf
// endpoints/files rather than directories worth recursing into — recursing
// into every extensionless 200 (an earlier version's behavior) wastes an
// entire calibration + full-wordlist pass on things like a JSON API
// endpoint ("/graphql", "/api/v1/users") that structurally cannot have
// meaningful children.
func looksLikeDirectory(r Result) bool {
	if strings.ContainsAny(urlPath(r.URL), "?#") {
		return false // a URL with a query string is an endpoint, not a directory
	}
	seg := lastSeg(urlPath(r.URL))
	if strings.Contains(seg, ".") {
		return false // looks like a file (app.js, config.bak), not a directory
	}
	if r.Status >= 300 && r.Status < 400 {
		// Only a redirect that actually looks like "this is a directory,
		// go to the trailing-slash form" is worth recursing into — not
		// any redirect whatsoever. Found against a real wordlist
		// (SecLists common.txt): several entries contain "//" (e.g.
		// "render/https://www.google.com"), which net/http's own
		// ServeMux auto-redirects to its slash-collapsed form as a
		// built-in path-cleaning behavior — a mechanical artifact of the
		// request shape, not a real directory, and recursing into each
		// one multiplied a handful of malformed-looking wordlist entries
		// into dozens of full wordlist re-scans.
		return strings.HasSuffix(r.RedirectTo, "/")
	}
	ct := strings.ToLower(r.ContentType)
	for _, leafType := range []string{
		"application/json", "application/xml", "application/octet-stream",
		"application/zip", "application/pdf", "image/", "video/", "audio/", "font/",
	} {
		if strings.Contains(ct, leafType) {
			return false
		}
	}
	// An earlier version treated an ambiguous/missing Content-Type as
	// "assume directory" (erring toward not missing a real one). Flipped
	// to require an explicit, non-leaf Content-Type after a real
	// comparison run: a calibration false positive on ".git/config" (a
	// FILE, which this server happened to serve with no Content-Type set)
	// got recursed into, multiplying one bad classification into a full
	// extra wordlist pass. Missing a genuine directory that serves no
	// Content-Type is a real but rarer cost than that cascade.
	return ct != "" && !strings.Contains(ct, "text/plain")
}
