package tech

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func hdr(kv ...string) http.Header {
	h := http.Header{}
	for i := 0; i+1 < len(kv); i += 2 {
		h.Add(kv[i], kv[i+1])
	}
	return h
}

func find(ds []Detection, name string) *Detection {
	for i := range ds {
		if ds[i].Name == name {
			return &ds[i]
		}
	}
	return nil
}

func TestDefaultPackLoadsCleanly(t *testing.T) {
	r := Default()
	if r.Skipped != 0 {
		t.Errorf("%d built-in pattern(s) do not compile", r.Skipped)
	}
	required := []string{"WordPress", "Drupal", "Joomla", "Django", "Flask", "FastAPI", "Ruby on Rails", "Laravel", "Symfony", "Spring Boot",
		"ASP.NET", "Express", "Node.js", "Next.js", "Nuxt", "Vite", "Nginx", "Apache HTTP Server", "Caddy", "Cloudflare",
		"Amazon Web Services", "Amazon S3", "Amazon CloudFront"}
	for _, n := range required {
		tc := r.Get(n)
		if tc == nil {
			t.Errorf("%s is missing from the pack", n)
			continue
		}
		if len(tc.Categories) == 0 {
			t.Errorf("%s has no category", n)
		}
	}
	for _, n := range r.Names() {
		for _, im := range r.Get(n).implies {
			if r.Get(im.name) == nil {
				t.Errorf("%s implies unknown %q", n, im.name)
			}
		}
	}
}

func TestAnalyzeFingerprints(t *testing.T) {
	r := Default()
	cases := []struct {
		name    string
		page    Page
		want    string
		version string
		also    []string
	}{
		{"nginx", Page{Header: hdr("Server", "nginx/1.25.3")}, "Nginx", "1.25.3", nil},
		{"nginx 404", Page{Body: []byte("<html><body><center><h1>404 Not Found</h1></center><hr><center>nginx/1.18.0</center></body></html>"), Header: hdr()}, "Nginx", "1.18.0", nil},
		{"apache not tomcat", Page{Header: hdr("Server", "Apache/2.4.57 (Debian)")}, "Apache HTTP Server", "2.4.57", nil},
		{"wordpress", Page{Header: hdr("Link", `<https://x.test/wp-json/>; rel="https://api.w.org/"`), Body: []byte(`<meta name="generator" content="WordPress 6.4.2" />`)}, "WordPress", "6.4.2", []string{"PHP"}},
		{"drupal", Page{Header: hdr("X-Generator", "Drupal 10 (https://www.drupal.org)")}, "Drupal", "10", []string{"PHP"}},
		{"joomla", Page{Body: []byte(`<meta name="generator" content="Joomla! - Open Source Content Management" />`)}, "Joomla", "", []string{"PHP"}},
		{"laravel", Page{Header: hdr("Set-Cookie", "laravel_session=eyJpdiI6IjEyMyJ9; path=/; httponly")}, "Laravel", "", []string{"PHP"}},
		{"symfony", Page{Header: hdr("X-Debug-Token", "a1b2c3")}, "Symfony", "", []string{"PHP"}},
		{"spring", Page{Body: []byte("<html><body><h1>Whitelabel Error Page</h1><p>This application has no explicit mapping for /error</p>")}, "Spring Boot", "", []string{"Java"}},
		{"django debug", Page{Body: []byte("<p>You're seeing this error because you have <code>DEBUG = True</code> in your Django settings file.</p>")}, "Django", "", []string{"Python"}},
		{"rails", Page{Body: []byte(`<meta name="csrf-param" content="authenticity_token" />`)}, "Ruby on Rails", "", []string{"Ruby"}},
		{"aspnet", Page{Header: hdr("X-AspNet-Version", "4.0.30319", "X-Powered-By", "ASP.NET")}, "ASP.NET", "4.0.30319", nil},
		{"express", Page{Header: hdr("X-Powered-By", "Express")}, "Express", "", []string{"Node.js"}},
		{"next", Page{Body: []byte(`<script id="__NEXT_DATA__" type="application/json">{}</script><script src="/_next/static/chunks/main.js"></script>`)}, "Next.js", "", []string{"React", "Node.js"}},
		{"nuxt", Page{Body: []byte(`<div id="__nuxt"></div><script src="/_nuxt/entry.js"></script>`)}, "Nuxt", "", []string{"Vue.js"}},
		{"vite dev", Page{Body: []byte(`<script type="module" src="/@vite/client"></script>`)}, "Vite", "", nil},
		{"werkzeug", Page{Header: hdr("Server", "Werkzeug/3.0.1 Python/3.12.1")}, "Werkzeug", "3.0.1", []string{"Python", "Flask"}},
		{"fastapi", Page{Header: hdr("Server", "uvicorn"), Body: []byte(`{"detail":"Not Found"}`)}, "FastAPI", "", []string{"Python"}},
		{"caddy", Page{Header: hdr("Server", "Caddy")}, "Caddy", "", nil},
		{"cloudflare", Page{Header: hdr("Server", "cloudflare", "CF-RAY", "8a1b2c3d4e5f-AMS")}, "Cloudflare", "", nil},
		{"cloudfront", Page{Header: hdr("Via", "1.1 abc.cloudfront.net (CloudFront)", "X-Amz-Cf-Id", "xyz")}, "Amazon CloudFront", "", []string{"Amazon Web Services"}},
		{"s3", Page{Header: hdr("Server", "AmazonS3"), Body: []byte(`<?xml version="1.0"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>b</Name></ListBucketResult>`)}, "Amazon S3", "", []string{"Amazon Web Services"}},
		{"tomcat", Page{Body: []byte(`<html><head><title>Apache Tomcat/9.0.80 - Error report</title>`)}, "Apache Tomcat", "9.0.80", []string{"Java"}},
	}
	for _, c := range cases {
		ds := r.Analyze(c.page)
		d := find(ds, c.want)
		if d == nil {
			t.Errorf("%s: %s not detected (got %v)", c.name, c.want, ds)
			continue
		}
		if d.Version != c.version {
			t.Errorf("%s: version %q, want %q", c.name, d.Version, c.version)
		}
		if len(d.Evidence) == 0 {
			t.Errorf("%s: no evidence", c.name)
		}
		for _, a := range c.also {
			if find(ds, a) == nil {
				t.Errorf("%s: %s should be implied (got %v)", c.name, a, ds)
			}
		}
	}
	if ds := r.Analyze(Page{Header: hdr("Server", "Apache-Coyote/1.1")}); find(ds, "Apache HTTP Server") != nil {
		t.Error("Apache-Coyote is Tomcat, not Apache httpd")
	}
	if ds := r.Analyze(Page{Header: hdr("Server", "Go"), Body: []byte("<html><body>hello</body></html>")}); len(ds) != 0 {
		t.Errorf("a plain page matched: %v", ds)
	}
}

func TestEvidenceNeverHoldsCookieValues(t *testing.T) {
	ds := Default().Analyze(Page{Header: hdr("Set-Cookie", "PHPSESSID=s3cr3t-session-value; path=/", "Set-Cookie", "laravel_session=another-secret")})
	for _, d := range ds {
		for _, e := range d.Evidence {
			if strings.Contains(e, "s3cr3t") || strings.Contains(e, "another-secret") {
				t.Errorf("%s evidence holds a cookie value: %q", d.Name, e)
			}
		}
	}
	if find(ds, "PHP") == nil || find(ds, "Laravel") == nil {
		t.Errorf("cookies not recognised: %v", ds)
	}
}

func TestConfidenceAddsUpAndImpliesScale(t *testing.T) {
	r := &Rules{techs: map[string]*Tech{}}
	err := r.Add([]byte(`{
	  "A": {"headers": {"X-A": "\\;confidence:40"}, "html": "aaa\\;confidence:30", "implies": "B\\;confidence:50"},
	  "B": {},
	  "C": {"html": "ccc", "requires": "Z"},
	  "D": {"html": "ddd", "excludes": "E"},
	  "E": {"html": "eee"},
	  "V": {"headers": {"X-V": "^v(\\d+)?\\;version:\\1?has \\1:none"}}
	}`), "test")
	if err != nil {
		t.Fatal(err)
	}
	ds := r.Analyze(Page{Header: hdr("X-A", "1", "X-V", "v"), Body: []byte("aaa ccc ddd eee")})
	if a := find(ds, "A"); a == nil || a.Confidence != 70 {
		t.Errorf("A: %+v (40+30)", a)
	}
	if b := find(ds, "B"); b == nil || b.Confidence != 35 || b.Evidence[0] != "implied by A" {
		t.Errorf("B: %+v (implied at 70%%×50%%)", b)
	}
	if find(ds, "C") != nil {
		t.Error("C requires Z, which is absent")
	}
	if find(ds, "E") != nil || find(ds, "D") == nil {
		t.Error("D excludes E")
	}
	if v := find(ds, "V"); v == nil || v.Version != "none" {
		t.Errorf("ternary version: %+v", v)
	}
	if v := find(r.Analyze(Page{Header: hdr("X-V", "v7")}), "V"); v == nil || v.Version != "has 7" {
		t.Errorf("ternary version with a group: %+v", v)
	}
}

// A Wappalyzer-format directory: one file per letter, categories.json
// beside them, patterns Go cannot compile skipped (and counted), and a
// redefinition of a built-in technology keeping hellhound's words.
func TestLoadWappalyzerDirectory(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "categories.json"), []byte(`{"22": {"name": "Web servers", "priority": 8}}`), 0o644)
	os.WriteFile(filepath.Join(dir, "a.json"), []byte(`{
	  "Acme Server": {"cats": [22], "headers": {"Server": "^Acme(?:/([\\d.]+))?\\;version:\\1"}, "website": "https://acme.test", "icon": "a.svg", "dom": {"#x": {"exists": ""}}, "js": {"acme": ""}},
	  "Lookaround": {"cats": [22], "html": "(?<=foo)bar", "headers": {"X-L": "1"}}
	}`), 0o644)
	os.WriteFile(filepath.Join(dir, "n.json"), []byte(`{"Nginx": {"cats": [22], "headers": {"Server": "^nginx(?:/([\\d.]+))?\\;version:\\1"}}}`), 0o644)
	r := Default()
	before := len(r.Words([]Detection{{Name: "Nginx", Confidence: 100}}, 50))
	if err := r.Load(dir); err != nil {
		t.Fatal(err)
	}
	if r.Skipped != 1 {
		t.Errorf("skipped %d, want 1 (the look-behind)", r.Skipped)
	}
	ds := r.Analyze(Page{Header: hdr("Server", "Acme/2.1")})
	if d := find(ds, "Acme Server"); d == nil || d.Version != "2.1" || d.Categories[0] != "Web servers" || d.Website != "https://acme.test" {
		t.Errorf("Acme: %+v", d)
	}
	if after := len(r.Words([]Detection{{Name: "Nginx", Confidence: 100}}, 50)); after != before || after == 0 {
		t.Errorf("redefined Nginx lost its words: %d -> %d", before, after)
	}
	if err := r.Load(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("a missing file must be an error")
	}
	bad := filepath.Join(dir, "bad")
	os.Mkdir(bad, 0o755)
	os.WriteFile(filepath.Join(bad, "x.json"), []byte(`{"X": {"html": 5}}`), 0o644)
	if err := r.Load(bad); err == nil || !strings.Contains(err.Error(), "X") {
		t.Errorf("a malformed technology must name itself: %v", err)
	}
}

func TestChecksAndWords(t *testing.T) {
	r := Default()
	ds := []Detection{{Name: "Spring Boot", Confidence: 100}, {Name: "Java", Confidence: 100}, {Name: "Vite", Confidence: 40}}
	cs := r.Checks(ds, 50)
	paths := map[string]bool{}
	for _, c := range cs {
		paths[c.Path] = true
		if c.Tech != "Spring Boot" {
			t.Errorf("unexpected check from %s", c.Tech)
		}
	}
	if !paths["/actuator"] || paths["/@vite/client"] {
		t.Errorf("checks: %v (Vite is below the confidence floor)", paths)
	}
	var act Check
	for _, c := range cs {
		if c.Path == "/actuator" {
			act = c.Check
		}
	}
	if _, ok := act.Confirm(200, []byte(`{"_links":{"self":{"href":"/actuator"}}}`)); !ok {
		t.Error("an actuator index must confirm")
	}
	if _, ok := act.Confirm(200, []byte(`<html><body>app shell</body></html>`)); ok {
		t.Error("an SPA shell must not confirm")
	}
	if _, ok := act.Confirm(404, []byte(`{"_links":{}}`)); ok {
		t.Error("a 404 must not confirm")
	}
	w := r.Words(ds, 50)
	if len(w) == 0 || w[0] != "actuator" {
		t.Errorf("words: %v", w)
	}
	if got := ResolvePath("https://h.test/app/", "/actuator"); got != "https://h.test/app/actuator" {
		t.Errorf("ResolvePath: %s", got)
	}
}

// Prose that names products is not those products.
func TestNoFalseStackOnPlainPages(t *testing.T) {
	body := []byte(`<html><body><p>We moved our blog from WordPress to a static site. See spring.io for the Spring docs,
	and our Django, Laravel and Next.js talks. Cookies: XSRF-TOKEN is set by our Angular app.</p></body></html>`)
	if ds := Default().Analyze(Page{Header: hdr("Server", "Go"), Body: body}); len(ds) != 0 {
		t.Errorf("prose mentioning products was fingerprinted as %v", ds)
	}
}
