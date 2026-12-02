// Directory-listing detection: when a server returns the raw contents of a
// directory (Apache mod_autoindex, nginx autoindex, Python SimpleHTTPServer,
// etc.) in response to a request for a directory URL, that's an immediate
// disclosure — every filename, often including intended-private backups, is
// visible. Classifying these distinctly from "a 200 that returned HTML" lets
// the operator triage them straight to the top.
package discover

import (
	"context"
	"fmt"
	"html"
	"path"
	"regexp"
	"strings"

	"github.com/securewithharshitrajput/hellhound/internal/engine"
)

// dirListingRe matches the heading a server-generated index page carries:
// Apache/nginx/lighttpd "Index of /path", Python http.server "Directory
// listing for /path", and IIS's "[To Parent Directory]" link. The match is
// anchored to the <title>/<h1> element (or the IIS link text) because looser
// markers such as "[DIR]" or a "Last modified" column also appear on
// ordinary documentation and changelog pages.
var dirListingRe = regexp.MustCompile(`(?i)<(?:title|h1)>\s*(?:Index of|Directory listing for|listing directory)\s+/[^<]*</(?:title|h1)>|\[To Parent Directory\]</a>`)

// ClassifyDirListings scans the Results' BodyPreview fields and promotes
// those matching a directory-listing fingerprint into a dedicated
// SecurityFinding. Requires status 200 — a 403 that says "listing disabled"
// is the opposite of a vulnerability.
func ClassifyDirListings(results []Result) []SecurityFinding {
	var out []SecurityFinding
	seen := map[string]bool{}
	for _, r := range results {
		if r.Status != 200 || len(r.BodyPreview) == 0 || seen[r.URL] {
			continue
		}
		marker, ok := DetectDirListing(r.BodyPreview)
		if !ok || len(r.BodyPreview) >= resultBodyPreviewCap {
			continue // a cut-off listing is fetched whole by ScanDirectoryListings
		}
		seen[r.URL] = true
		out = append(out, listingFinding(r.URL, marker, r.BodyPreview))
	}
	return out
}

// DetectDirListing returns the matching heading and true if body looks like
// a server-generated directory index.
func DetectDirListing(body []byte) (string, bool) {
	m := dirListingRe.Find(body)
	if m == nil {
		return "", false
	}
	if len(m) > 100 {
		m = m[:100]
	}
	return string(m), true
}

// ScanDirectoryListings opens each discovered directory — a hit that
// redirects "/x" to "/x/" — and reports the ones whose index is a
// server-generated file listing. The redirect itself carries no listing;
// only the slash form shows it, and without this step the most common
// listing of all (Apache's "Index of /backup") goes unreported.
func ScanDirectoryListings(ctx context.Context, eng *engine.Engine, results []Result) []SecurityFinding {
	seen := map[string]bool{}
	var urls []string
	for _, r := range results {
		if r.Status != 200 {
			continue
		}
		if _, ok := DetectDirListing(r.BodyPreview); ok && len(r.BodyPreview) >= resultBodyPreviewCap && !seen[r.URL] {
			seen[r.URL] = true // a listing cut off in the preview: read it whole
			urls = append(urls, r.URL)
		} else if strings.HasSuffix(urlPath(r.URL), "/") {
			seen[r.URL] = true // already classified from its own body
		}
	}
	for _, r := range results {
		if r.Status < 300 || r.Status >= 400 || strings.ContainsAny(r.URL, "?#") {
			continue
		}
		target := pathOnly(r.RedirectTo)
		if target == "" || !strings.HasSuffix(target, "/") || strings.TrimRight(target, "/") != strings.TrimRight(urlPath(r.URL), "/") {
			continue
		}
		u := strings.TrimRight(r.URL, "/") + "/"
		if !seen[u] {
			seen[u] = true
			urls = append(urls, u)
		}
	}
	if len(urls) == 0 || ctx.Err() != nil {
		return nil
	}
	reqs := make([]engine.Request, len(urls))
	for i, u := range urls {
		reqs[i] = engine.Request{Method: "GET", URL: u}
	}
	var out []SecurityFinding
	for i, resp := range eng.DoAll(ctx, reqs) {
		if resp.Err != nil || resp.Status != 200 {
			continue
		}
		if marker, ok := DetectDirListing(resp.Body); ok {
			out = append(out, listingFinding(urls[i], marker, resp.Body))
		}
	}
	return out
}

// listingHrefRe pulls the file links out of a directory index.
var listingHrefRe = regexp.MustCompile(`(?i)href\s*=\s*["']([^"'?#]+)["']`)

// riskyExt are file types that should never be downloadable from a web
// folder: database dumps, archives of the site, backups, keys, secrets.
var riskyExt = []string{".sql", ".sql.gz", ".dump", ".db", ".sqlite", ".sqlite3", ".mdb", ".bak", ".old", ".orig", ".swp",
	".zip", ".tar", ".tar.gz", ".tgz", ".gz", ".7z", ".rar", ".pem", ".key", ".p12", ".pfx", ".kdbx", ".kdb",
	".env", ".ini", ".conf", ".config", ".log", ".csv", ".xls", ".xlsx", ".pyc", ".jks", ".ovpn"}

// riskyListingFiles returns the files in a directory index whose names say
// they should not be public, at most a dozen.
func riskyListingFiles(body []byte) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range listingHrefRe.FindAllSubmatch(body, 500) {
		name := path.Base(html.UnescapeString(string(m[1])))
		lower := strings.ToLower(name)
		if name == "" || name == "." || name == ".." || name == "/" || seen[lower] || strings.HasSuffix(string(m[1]), "/") {
			continue
		}
		for _, ext := range riskyExt {
			if strings.HasSuffix(lower, ext) || lower == ".env" || strings.HasPrefix(lower, ".env.") || strings.Contains(lower, ".bak") ||
				strings.Contains(lower, ".log.") || strings.Contains(lower, ".sql.") { // rotated logs, compressed dumps
				seen[lower] = true
				out = append(out, name)
				break
			}
		}
		if len(out) >= 12 {
			break
		}
	}
	return out
}

// listingFinding builds the dir-listing finding, raised to high when the
// listing exposes backups, dumps, keys or other files that should never be
// public.
func listingFinding(url, marker string, body []byte) SecurityFinding {
	f := SecurityFinding{Type: "dir-listing", Severity: "medium", URL: url,
		Description: "directory listing enabled — every filename in this directory is enumerable, including non-linked backups",
		Evidence:    marker}
	if risky := riskyListingFiles(body); len(risky) > 0 {
		f.Severity = "high"
		f.Description = fmt.Sprintf("directory listing exposes %d file(s) that should never be public (backups, dumps, keys, logs) — download and review them", len(risky))
		f.Evidence = strings.Join(risky, ", ")
	}
	return f
}
