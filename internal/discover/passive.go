package discover

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/securewithharshitrajput/hellhound/internal/engine"
)

// Passive sources: public archives that recorded a site's URLs over the
// years. Querying them sends only the hostname to the archive, never a
// request to the target. Old URLs are where forgotten endpoints, backups
// and retired admin pages turn up — the ones no wordlist names and no link
// on today's site points to.
//
// The base URLs are variables so tests can point them at local servers.
var (
	waybackBase      = "https://web.archive.org"
	commonCrawlIndex = "https://index.commoncrawl.org/collinfo.json"
	otxBase          = "https://otx.alienvault.com"
)

// PassiveSources are the archives hellhound knows, by flag name.
var PassiveSources = []string{"wayback", "commoncrawl", "otx"}

// PassiveConfig configures PassiveURLs.
type PassiveConfig struct {
	Sources    []string     // subset of PassiveSources; empty means all
	Max        int          // most URLs taken from each source (default 10000)
	Client     *http.Client // client for the archives (not the target's engine)
	UserAgent  string
	Subdomains bool   // also keep URLs on subdomains of the host
	OTXKey     string // AlienVault OTX API key (OTX_API_KEY); OTX refuses URL lists without one
}

// PassiveResult is what the archives returned for a host.
type PassiveResult struct {
	URLs      []string          // distinct in-scope URLs, sorted
	PerSource map[string]int    // URLs contributed by each source
	Errors    map[string]string // sources that failed, and why
}

// PassiveURLs asks every configured archive, in parallel, for the URLs it
// recorded for host, and returns the distinct ones on that host (or its
// subdomains when cfg.Subdomains). Static assets other than scripts are
// dropped: an archived logo says nothing; an archived script can name APIs.
func PassiveURLs(ctx context.Context, host string, cfg PassiveConfig) PassiveResult {
	if cfg.Max <= 0 {
		cfg.Max = 10000
	}
	if cfg.Client == nil {
		cfg.Client = http.DefaultClient
	}
	if len(cfg.Sources) == 0 {
		cfg.Sources = PassiveSources
	}
	host = strings.ToLower(strings.TrimSpace(host))
	fetchers := map[string]func(context.Context, PassiveConfig, string) ([]string, error){
		"wayback": fetchWayback, "commoncrawl": fetchCommonCrawl, "otx": fetchOTX,
	}
	res := PassiveResult{PerSource: map[string]int{}, Errors: map[string]string{}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	seen := map[string]bool{}
	for _, name := range cfg.Sources {
		fetch := fetchers[name]
		if fetch == nil {
			res.Errors[name] = "unknown source"
			continue
		}
		wg.Add(1)
		go func(name string, fetch func(context.Context, PassiveConfig, string) ([]string, error)) {
			defer wg.Done()
			urls, err := fetch(ctx, cfg, host)
			mu.Lock()
			defer mu.Unlock()
			if err != nil && len(urls) == 0 {
				res.Errors[name] = err.Error()
				return
			}
			for _, raw := range urls {
				u, ok := keepPassive(raw, host, cfg.Subdomains)
				if !ok || seen[u] {
					continue
				}
				seen[u] = true
				res.PerSource[name]++
				res.URLs = append(res.URLs, u)
			}
		}(name, fetch)
	}
	wg.Wait()
	sort.Strings(res.URLs)
	return res
}

// keepPassive normalises an archived URL and reports whether it belongs to
// the target and is worth checking.
func keepPassive(raw, host string, subdomains bool) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", false
	}
	h := strings.ToLower(u.Hostname())
	if h != host && !(subdomains && strings.HasSuffix(h, "."+host)) {
		return "", false
	}
	u.Fragment = ""
	if injectionJunk(u) {
		return "", false
	}
	p := strings.ToLower(u.Path)
	if IsStaticAsset(p) && !strings.HasSuffix(p, ".js") && !strings.HasSuffix(p, ".mjs") {
		return "", false
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String(), true
}

// injectionJunk reports whether an archived URL is someone's attack probe
// rather than a page: popular sites are full of recorded XSS and SQL
// injection attempts ("/\"><script>alert(1)…"), which are not endpoints.
func injectionJunk(u *url.URL) bool {
	s := strings.ToLower(u.Path + "?" + u.RawQuery)
	if dec, err := url.QueryUnescape(s); err == nil {
		s = dec
	}
	for _, bad := range []string{"<", ">", "\"", "'", "javascript:", "alert(", "onerror", "onload=", "union select", "../", "${", "{{"} {
		if strings.Contains(s, bad) {
			return true
		}
	}
	return false
}

// passiveGet fetches an archive URL, retrying once on a gateway error:
// the archives' index servers are often briefly overloaded (502/503/504).
func passiveGet(ctx context.Context, cfg PassiveConfig, rawURL string, header ...string) (*http.Response, error) {
	resp, err := passiveGetOnce(ctx, cfg, rawURL, header...)
	if err != nil && ctx.Err() == nil && strings.HasPrefix(err.Error(), "HTTP 50") {
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(3 * time.Second):
		}
		resp, err = passiveGetOnce(ctx, cfg, rawURL, header...)
	}
	return resp, err
}

func passiveGetOnce(ctx context.Context, cfg PassiveConfig, rawURL string, header ...string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	if cfg.UserAgent != "" {
		req.Header.Set("User-Agent", cfg.UserAgent)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := cfg.Client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == 404 {
		resp.Body.Close()
		return nil, nil // the archive has nothing for this host
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return resp, nil
}

// fetchWayback reads the Wayback Machine's CDX index: one original URL per
// line, collapsed to distinct URLs.
func fetchWayback(ctx context.Context, cfg PassiveConfig, host string) ([]string, error) {
	pattern := host + "/*"
	if cfg.Subdomains {
		pattern = "*." + host + "/*"
	}
	q := url.Values{"url": {pattern}, "output": {"text"}, "fl": {"original"}, "collapse": {"urlkey"}, "limit": {fmt.Sprint(cfg.Max)}}
	resp, err := passiveGet(ctx, cfg, waybackBase+"/cdx/search/cdx?"+q.Encode())
	if err != nil || resp == nil {
		return nil, err
	}
	defer resp.Body.Close()
	return readLines(resp.Body, cfg.Max)
}

// fetchCommonCrawl finds the newest Common Crawl index, then asks it for
// the host's URLs (one JSON object per line).
func fetchCommonCrawl(ctx context.Context, cfg PassiveConfig, host string) ([]string, error) {
	resp, err := passiveGet(ctx, cfg, commonCrawlIndex)
	if err != nil || resp == nil {
		return nil, err
	}
	var indexes []struct {
		API string `json:"cdx-api"`
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&indexes)
	resp.Body.Close()
	if err != nil || len(indexes) == 0 || indexes[0].API == "" {
		return nil, fmt.Errorf("could not read the Common Crawl index list")
	}
	pattern := host + "/*"
	if cfg.Subdomains {
		pattern = "*." + host
	}
	q := url.Values{"url": {pattern}, "output": {"json"}, "fl": {"url"}, "limit": {fmt.Sprint(cfg.Max)}}
	// The newest index is the one most often overloaded; the one before it
	// covers nearly the same URLs.
	for i := 0; i < len(indexes) && i < 2; i++ {
		resp, err = passiveGet(ctx, cfg, indexes[i].API+"?"+q.Encode())
		if err == nil || ctx.Err() != nil {
			break
		}
	}
	if err != nil || resp == nil {
		return nil, err
	}
	defer resp.Body.Close()
	lines, err := readLines(resp.Body, cfg.Max)
	var out []string
	for _, l := range lines {
		var rec struct {
			URL string `json:"url"`
		}
		if json.Unmarshal([]byte(l), &rec) == nil && rec.URL != "" {
			out = append(out, rec.URL)
		}
	}
	return out, err
}

// fetchOTX pages through AlienVault OTX's URL list for the host.
func fetchOTX(ctx context.Context, cfg PassiveConfig, host string) ([]string, error) {
	var out []string
	for page := 1; page <= 20 && len(out) < cfg.Max; page++ {
		var hdr []string
		if cfg.OTXKey != "" {
			hdr = []string{"X-OTX-API-KEY", cfg.OTXKey}
		}
		resp, err := passiveGet(ctx, cfg, fmt.Sprintf("%s/api/v1/indicators/hostname/%s/url_list?limit=500&page=%d", otxBase, url.PathEscape(host), page), hdr...)
		if err != nil && (err.Error() == "HTTP 403" || err.Error() == "HTTP 401") && cfg.OTXKey == "" {
			return out, fmt.Errorf("needs a free API key — set OTX_API_KEY")
		}
		if err != nil || resp == nil {
			return out, err
		}
		var doc struct {
			URLList []struct {
				URL string `json:"url"`
			} `json:"url_list"`
			HasNext bool `json:"has_next"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&doc)
		resp.Body.Close()
		if err != nil {
			return out, fmt.Errorf("unreadable OTX answer: %v", err)
		}
		for _, u := range doc.URLList {
			out = append(out, u.URL)
		}
		if !doc.HasNext || len(doc.URLList) == 0 {
			break
		}
	}
	return out, nil
}

func readLines(r io.Reader, max int) ([]string, error) {
	sc := bufio.NewScanner(io.LimitReader(r, 64<<20))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	var out []string
	for sc.Scan() && len(out) < max {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			out = append(out, l)
		}
	}
	return out, sc.Err()
}

// PassiveLive is an archived URL that still answers on the live site.
type PassiveLive struct {
	URL    string `json:"url"`
	Status int    `json:"status"`
	Length int    `json:"length"`
}

// CheckPassive requests archived URLs on the live target (through eng, so
// scope, rate limits and headers apply) and returns those that still
// answer — anything but a request error or 404/410. At most maxPerPattern
// URLs sharing one URL pattern are checked (a 10,000-product archive is
// one pattern), and at most max in all. checked is how many were sent.
func CheckPassive(ctx context.Context, eng *engine.Engine, urls []string, maxPerPattern, max int) (live []PassiveLive, checked int) {
	perPattern := map[string]int{}
	var reqs []string
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		if maxPerPattern > 0 {
			pat := u.Host + URLPattern(u)
			if perPattern[pat] >= maxPerPattern {
				continue
			}
			perPattern[pat]++
		}
		reqs = append(reqs, raw)
		if max > 0 && len(reqs) >= max {
			break
		}
	}
	batch := make([]engine.Request, len(reqs))
	for i, u := range reqs {
		batch[i] = engine.Request{Method: "GET", URL: u}
	}
	for i, r := range eng.DoAll(ctx, batch) {
		if r.Err != nil || r.Status == 404 || r.Status == 410 {
			continue
		}
		live = append(live, PassiveLive{URL: reqs[i], Status: r.Status, Length: r.Length})
	}
	return live, len(reqs)
}
