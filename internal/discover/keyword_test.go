package discover

import (
	"context"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"
)

func numbers(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprint(i)
	}
	return out
}

func hitWords(res []Result) string {
	var w []string
	for _, r := range res {
		w = append(w, strings.TrimPrefix(r.path, "/"))
	}
	sort.Strings(w)
	return strings.Join(w, " ")
}

// An API whose "not found" answer is a 200 JSON error with a random request
// id and timestamp — sizes vary, so exact-size filtering cannot work.
func TestKeywordFuzzQueryParameter(t *testing.T) {
	valid := map[string]string{"7": "alice", "42": "bob", "1337": "root"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		id := r.URL.Query().Get("id")
		if name, ok := valid[id]; ok {
			fmt.Fprintf(w, `{"id":%s,"name":"%s","email":"%s@example.com","role":"user"}`, id, name, name)
			return
		}
		fmt.Fprintf(w, `{"error":"user %s not found","request_id":"%x","ts":"%s"}`, id, rand.Int63n(1<<uint(20+rand.Intn(40))), time.Now().Format(time.RFC3339Nano))
	}))
	defer srv.Close()
	res, err := KeywordFuzz(context.Background(), testEngine(), Template{URL: srv.URL + "/api/user?id=FUZZ"}, numbers(1500), Options{CalibrationN: 6})
	if err != nil {
		t.Fatal(err)
	}
	if got := hitWords(res); got != "1337 42 7" {
		t.Errorf("hits = %q, want 1337 42 7", got)
	}
}

func TestKeywordFuzzPostBodyAndHeader(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(405)
			return
		}
		r.ParseForm()
		if r.FormValue("pass") == "letmein" && r.Header.Get("X-Tenant") == "acme" {
			http.Redirect(w, r, "/dashboard", http.StatusFound)
			return
		}
		page(w, 200, "<h1>Login</h1><p>Invalid username or password</p>")
	}))
	defer srv.Close()
	words := append(numbers(300), "letmein")
	tmpl := Template{URL: srv.URL + "/login", Body: "user=admin&pass=FUZZ", Headers: map[string]string{"X-Tenant": "acme", "Content-Type": "application/x-www-form-urlencoded"}}
	res, err := KeywordFuzz(context.Background(), testEngine(), tmpl, words, Options{CalibrationN: 6})
	if err != nil {
		t.Fatal(err)
	}
	if got := hitWords(res); got != "letmein" {
		t.Errorf("hits = %q, want letmein", got)
	}

	// The same word placed in a header instead.
	hdr := Template{Method: "POST", URL: srv.URL + "/login", Body: "user=admin&pass=letmein", Headers: map[string]string{"X-Tenant": "FUZZ", "Content-Type": "application/x-www-form-urlencoded"}}
	res, _ = KeywordFuzz(context.Background(), testEngine(), hdr, append(numbers(200), "acme"), Options{CalibrationN: 6})
	if got := hitWords(res); got != "acme" {
		t.Errorf("header hits = %q, want acme", got)
	}
}

func TestTemplateBuildEncodesByPosition(t *testing.T) {
	r := Template{URL: "http://x/files/FUZZ?q=FUZZ"}.build("a b&c")
	if r.URL != "http://x/files/a%20b&c?q=a+b%26c" {
		t.Errorf("URL = %q", r.URL)
	}
	if r := (Template{URL: "http://x/", Body: "p=FUZZ"}).build("1"); r.Method != "POST" {
		t.Error("a body without -X should default to POST")
	}
}

func TestGenerateCombos(t *testing.T) {
	lists := [][]string{{"a", "b"}, {"1", "2", "3"}}
	var cluster []string
	generateCombos(lists, "clusterbomb", func(c []string) bool {
		cluster = append(cluster, strings.Join(c, "-"))
		return true
	})
	wantCluster := "a-1 a-2 a-3 b-1 b-2 b-3"
	if got := strings.Join(cluster, " "); got != wantCluster {
		t.Errorf("clusterbomb = %q, want %q", got, wantCluster)
	}
	var pitch []string
	generateCombos(lists, "pitchfork", func(c []string) bool {
		pitch = append(pitch, strings.Join(c, "-"))
		return true
	})
	if got := strings.Join(pitch, " "); got != "a-1 b-2" {
		t.Errorf("pitchfork = %q, want a-1 b-2", got)
	}
	if n := comboCount(lists, "clusterbomb"); n != 6 {
		t.Errorf("clusterbomb count = %d, want 6", n)
	}
	if n := comboCount(lists, "pitchfork"); n != 2 {
		t.Errorf("pitchfork count = %d, want 2", n)
	}
}

func TestBuildWordsDoesNotClobberFUZZ2(t *testing.T) {
	tmpl := Template{URL: "http://x/FUZZ/FUZZ2?p=FUZZ&q=FUZZ2"}
	r := tmpl.buildWords([]string{"one", "two"})
	if r.URL != "http://x/one/two?p=one&q=two" {
		t.Errorf("URL = %q, want http://x/one/two?p=one&q=two", r.URL)
	}
	// A word that itself looks like a placeholder must not be expanded again.
	r = tmpl.buildWords([]string{"FUZZ2", "FUZZ"})
	if r.URL != "http://x/FUZZ2/FUZZ?p=FUZZ2&q=FUZZ" {
		t.Errorf("re-expansion: URL = %q", r.URL)
	}
	if got := tmpl.KeywordSlots(); got != 2 {
		t.Errorf("KeywordSlots = %d, want 2", got)
	}
}

func TestKeywordFuzzMultiClusterbomb(t *testing.T) {
	valid := map[string]bool{"admin/root": true, "bob/user": true}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		user, role := r.URL.Query().Get("u"), r.URL.Query().Get("r")
		if valid[user+"/"+role] {
			fmt.Fprintf(w, `{"user":%q,"role":%q,"found":true}`, user, role)
			return
		}
		fmt.Fprintf(w, `{"error":"no such pair","request_id":"%x"}`, rand.Int63())
	}))
	defer srv.Close()
	tmpl := Template{URL: srv.URL + "/api?u=FUZZ&r=FUZZ2"}
	lists := [][]string{{"admin", "bob", "carol"}, {"root", "user", "guest"}}
	res, err := KeywordFuzzMulti(context.Background(), testEngine(), tmpl, lists, "clusterbomb", Options{CalibrationN: 6})
	if err != nil {
		t.Fatal(err)
	}
	if got := hitWords(res); got != "admin/root bob/user" {
		t.Errorf("hits = %q, want admin/root bob/user", got)
	}
}

func TestKeywordFuzzMultiPitchfork(t *testing.T) {
	valid := map[string]bool{"admin/root": true}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		user, role := r.URL.Query().Get("u"), r.URL.Query().Get("r")
		if valid[user+"/"+role] {
			fmt.Fprintf(w, `{"user":%q,"role":%q,"found":true}`, user, role)
			return
		}
		fmt.Fprintf(w, `{"error":"no such pair","request_id":"%x"}`, rand.Int63())
	}))
	defer srv.Close()
	tmpl := Template{URL: srv.URL + "/api?u=FUZZ&r=FUZZ2"}
	// Only the first row pairs; clusterbomb would also try admin/user etc.
	lists := [][]string{{"admin", "bob"}, {"root", "user"}}
	res, err := KeywordFuzzMulti(context.Background(), testEngine(), tmpl, lists, "pitchfork", Options{CalibrationN: 6})
	if err != nil {
		t.Fatal(err)
	}
	if got := hitWords(res); got != "admin/root" {
		t.Errorf("hits = %q, want admin/root", got)
	}
}

// A blind time-based case: every answer has the same body, but one value
// makes the server take 400 ms. Calibration alone cannot see it; -mt can.
func TestMatchTimeFindsSlowAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("id") == "sleep" {
			time.Sleep(400 * time.Millisecond)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer srv.Close()
	words := append(numbers(60), "sleep")
	tmpl := Template{URL: srv.URL + "/api?id=FUZZ"}
	res, _ := KeywordFuzz(context.Background(), testEngine(), tmpl, words, Options{CalibrationN: 6})
	if len(res) != 0 {
		t.Fatalf("without -mt nothing should differ, got %q", hitWords(res))
	}
	mt, _ := ParseTimeRule(">250")
	res, _ = KeywordFuzz(context.Background(), testEngine(), tmpl, words, Options{CalibrationN: 6, MatchTime: mt})
	if got := hitWords(res); got != "sleep" {
		t.Errorf("-mt >250 hits = %q, want sleep", got)
	}
	ft, _ := ParseTimeRule(">250")
	res, _ = KeywordFuzz(context.Background(), testEngine(), tmpl, words, Options{CalibrationN: 6, MatchTime: mt, FilterTime: ft})
	if len(res) != 0 {
		t.Errorf("-ft should win over -mt, got %q", hitWords(res))
	}
}

func TestParseTimeRule(t *testing.T) {
	r, err := ParseTimeRule(">2000")
	if err != nil || !r.Greater || r.Limit != 2*time.Second || !r.Matches(3*time.Second) || r.Matches(time.Second) {
		t.Errorf(">2000: %+v %v", r, err)
	}
	if r, _ := ParseTimeRule("<100"); r.Greater || !r.Matches(50*time.Millisecond) {
		t.Errorf("<100: %+v", r)
	}
	for _, bad := range []string{"2000", ">", ">abc", "=5", ">-1"} {
		if _, err := ParseTimeRule(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if r, err := ParseTimeRule(""); r != nil || err != nil {
		t.Error("empty rule should be nil, nil")
	}
}
