package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/securewithharshitrajput/hellhound/internal/discover"
	"github.com/securewithharshitrajput/hellhound/internal/engine"
)

func TestReplayHitsThroughProxy(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.String()+" "+string(body))
		mu.Unlock()
		w.WriteHeader(200) // a proxy would forward; recording is enough here
	}))
	defer proxy.Close()

	results := []discover.Result{
		{URL: "http://target.test/admin", Request: engine.Request{Method: "GET", URL: "http://target.test/admin"}},
		{URL: "http://target.test/login", Request: engine.Request{Method: "POST", URL: "http://target.test/login", Body: []byte("user=admin&pass=letmein")}},
		{URL: "http://target.test/admin", Request: engine.Request{Method: "GET", URL: "http://target.test/admin"}}, // duplicate
	}
	crawl := []discover.CrawlResult{{URL: "http://target.test/about"}}
	replayHits(context.Background(), engine.DefaultConfig(), proxy.URL, results, crawl, nil)

	sort.Strings(seen)
	got := strings.Join(seen, "\n")
	want := "GET http://target.test/about \nGET http://target.test/admin \nPOST http://target.test/login user=admin&pass=letmein"
	if got != want {
		t.Errorf("proxy saw:\n%s\nwant:\n%s", got, want)
	}
}

func TestReplayWithoutProxyDoesNothing(t *testing.T) {
	// No proxy configured: must not send anything (and must not panic).
	replayHits(context.Background(), engine.DefaultConfig(), "", []discover.Result{{URL: "http://target.test/x"}}, nil, nil)
}
