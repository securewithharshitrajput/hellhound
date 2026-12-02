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
