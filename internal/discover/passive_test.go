package discover

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// mockArchives serves the three archive APIs locally and points the
// package at them for the duration of the test.
func mockArchives(t *testing.T, failOTX bool) {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/cdx/search/cdx":
			if r.URL.Query().Get("url") != "shop.example/*" {
				t.Errorf("wayback asked for %q", r.URL.Query().Get("url"))
			}
			fmt.Fprint(w, "http://shop.example/\nhttps://shop.example/old-admin/login.php\nhttps://shop.example/img/logo.png\nhttps://shop.example/static/app.js\nhttps://other.example/x\nhttps://shop.example/old-admin/login.php#frag\n")
		case r.URL.Path == "/collinfo.json":
			fmt.Fprintf(w, `[{"id":"CC-MAIN-2026-40","cdx-api":"%s/CC-MAIN-2026-40-index"},{"id":"CC-MAIN-2026-30","cdx-api":"%s/old"}]`, srv.URL, srv.URL)
		case r.URL.Path == "/CC-MAIN-2026-40-index":
			fmt.Fprint(w, `{"url":"https://shop.example/api/v1/export?fmt=csv"}`+"\n"+`{"url":"https://shop.example/backup.zip"}`+"\n")
		case strings.HasPrefix(r.URL.Path, "/api/v1/indicators/hostname/"):
			if failOTX {
				w.WriteHeader(503)
				return
			}
			if r.URL.Query().Get("page") == "1" {
				fmt.Fprint(w, `{"url_list":[{"url":"https://shop.example/debug/vars"}],"has_next":true}`)
			} else {
				fmt.Fprint(w, `{"url_list":[{"url":"https://dev.shop.example/internal"}],"has_next":false}`)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	oldW, oldC, oldO := waybackBase, commonCrawlIndex, otxBase
	waybackBase, commonCrawlIndex, otxBase = srv.URL, srv.URL+"/collinfo.json", srv.URL
	t.Cleanup(func() { srv.Close(); waybackBase, commonCrawlIndex, otxBase = oldW, oldC, oldO })
}

func TestPassiveURLsMergesSources(t *testing.T) {
	mockArchives(t, false)
	res := PassiveURLs(context.Background(), "shop.example", PassiveConfig{})
	want := "http://shop.example/ https://shop.example/api/v1/export?fmt=csv https://shop.example/backup.zip https://shop.example/debug/vars https://shop.example/old-admin/login.php https://shop.example/static/app.js"
	if got := strings.Join(res.URLs, " "); got != want {
		t.Errorf("URLs =\n %s\nwant\n %s", got, want)
	}
	if res.PerSource["wayback"] != 3 || res.PerSource["commoncrawl"] != 2 || res.PerSource["otx"] != 1 || len(res.Errors) != 0 {
		t.Errorf("per source %v, errors %v", res.PerSource, res.Errors)
	}
}

func TestPassiveSubdomainsAndFailingSource(t *testing.T) {
	mockArchives(t, true)
	res := PassiveURLs(context.Background(), "shop.example", PassiveConfig{Sources: []string{"otx", "commoncrawl"}, Subdomains: true})
	if res.Errors["otx"] == "" {
		t.Error("a failing source should be reported, not hidden")
	}
	if len(res.URLs) != 2 {
		t.Errorf("want the two Common Crawl URLs despite OTX failing, got %v", res.URLs)
	}
}

func TestCheckPassiveKeepsLiveAndCapsPatterns(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/old-admin/login.php":
			page(w, 200, "old admin")
		case strings.HasPrefix(r.URL.Path, "/product/"):
			page(w, 200, "product")
		case r.URL.Path == "/gone":
			w.WriteHeader(410)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	urls := []string{srv.URL + "/old-admin/login.php", srv.URL + "/gone", srv.URL + "/missing"}
	for i := 0; i < 20; i++ {
		urls = append(urls, fmt.Sprintf("%s/product/%d", srv.URL, 1000+i))
	}
	live, checked := CheckPassive(context.Background(), testEngine(), urls, 3, 0)
	if checked != 6 {
		t.Errorf("checked %d, want 6 (3 singles + 3 of the 20 products)", checked)
	}
	if len(live) != 4 || !strings.HasSuffix(live[0].URL, "/old-admin/login.php") {
		t.Errorf("live = %+v", live)
	}
}

func TestPassiveDropsInjectionJunk(t *testing.T) {
	for _, raw := range []string{
		`http://shop.example/%22%3E%3Cscript%3Ealert(1)%3C/script%3E`,
		`http://shop.example/search?q=%27%20union%20select%201--`,
		`http://shop.example/x?next=javascript:alert(1)`,
		`http://shop.example/../../etc/passwd`,
	} {
		if u, ok := keepPassive(raw, "shop.example", false); ok {
			t.Errorf("attack probe kept: %s", u)
		}
	}
	if _, ok := keepPassive("http://shop.example/api/v2/orders?id=7", "shop.example", false); !ok {
		t.Error("ordinary API URL dropped")
	}
}

func TestOTXWithoutKeyExplainsWhy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-OTX-API-KEY") == "" {
			w.WriteHeader(403)
			return
		}
		fmt.Fprint(w, `{"url_list":[{"url":"https://shop.example/legacy"}],"has_next":false}`)
	}))
	defer srv.Close()
	old := otxBase
	otxBase = srv.URL
	defer func() { otxBase = old }()
	res := PassiveURLs(context.Background(), "shop.example", PassiveConfig{Sources: []string{"otx"}})
	if !strings.Contains(res.Errors["otx"], "OTX_API_KEY") {
		t.Errorf("error = %q, want a hint about OTX_API_KEY", res.Errors["otx"])
	}
	res = PassiveURLs(context.Background(), "shop.example", PassiveConfig{Sources: []string{"otx"}, OTXKey: "k"})
	if len(res.URLs) != 1 {
		t.Errorf("with a key: %v %v", res.URLs, res.Errors)
	}
}
