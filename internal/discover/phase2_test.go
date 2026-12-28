package discover

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securewithharshitrajput/hellhound/internal/analyze"
)

// countingServer serves a soft-404 site (every unknown path is a 200
// "not found" page with the path echoed) with a few real pages, and counts
// the requests per path.
type countingServer struct {
	mu   sync.Mutex
	hits map[string]int
	real map[string]string
}

func (s *countingServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.hits[r.URL.Path]++
	s.mu.Unlock()
	if body, ok := s.real[r.URL.Path]; ok {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, body)
		return
	}
	page(w, 200, "<h1>Sorry</h1><p>We could not find "+r.URL.Path+" on this shop.</p><p>Try the search box or go back home.</p>")
}

func (s *countingServer) reset() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.hits
	s.hits = map[string]int{}
	return old
}

func newCountingServer() (*countingServer, *httptest.Server) {
	cs := &countingServer{hits: map[string]int{}, real: map[string]string{
		"/w0005": `{"user":"alice","role":"admin","created":"2024-01-01"}`,
		"/w0120": `{"backup":"nightly","size":123456,"path":"/var/backups"}`,
		"/w0310": `{"debug":true,"build":"9f2c1e","env":"staging"}`,
	}}
	return cs, httptest.NewServer(cs)
}

func manyWords(n int) []string {
	w := make([]string, n)
	for i := range w {
		w[i] = fmt.Sprintf("w%04d", i)
	}
	return w
}

// A scan interrupted part-way through a directory and resumed from the
// periodic in-directory checkpoint ends with exactly the results of an
// uninterrupted scan, and does not send again the candidates the first run
// had already had answered.
func TestMidDirectoryResume(t *testing.T) {
	cs, srv := newCountingServer()
	defer srv.Close()
	words := manyWords(400)
	base := Options{BaseURL: srv.URL, Wordlist: words, CalibrationN: 6, MaxDepth: 0}

	full, _ := New(testEngine(), base).Run(context.Background(), "/")
	want := foundPaths(srv.URL, full)
	if len(want) != 3 {
		t.Fatalf("reference scan found %v, want the 3 real pages", want)
	}

	cs.reset()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var saved []byte
	first := base
	first.CheckpointEvery = time.Nanosecond // every response, for the test
	first.OnProgress = func(dir string, done, total, hits int) {
		if done >= 200 {
			cancel()
		}
	}
	first.OnCheckpoint = func(cp Checkpoint) {
		if cp.Partial != nil {
			saved, _ = json.Marshal(cp) // through JSON, as the CLI stores it
		}
	}
	New(testEngine(), first).Run(ctx, "/")
	firstHits := cs.reset()
	if saved == nil {
		t.Fatal("no in-directory checkpoint was saved")
	}
	var cp Checkpoint
	if err := json.Unmarshal(saved, &cp); err != nil {
		t.Fatal(err)
	}
	p := cp.Partial
	if p.Dir != "/" || len(cp.Pending) != 1 || cp.Pending[0] != "/" {
		t.Fatalf("partial checkpoint for %q, pending %v", p.Dir, cp.Pending)
	}
	if p.Done < 150 || p.Done >= len(words) {
		t.Fatalf("done mark %d: the first run answered about 200 of %d", p.Done, len(words))
	}
	for i := 0; i < p.Done; i++ { // the mark never passes an unanswered candidate
		if firstHits["/"+words[i]] == 0 {
			t.Fatalf("candidate %d (%s) is below the done mark %d but was never answered", i, words[i], p.Done)
		}
	}

	second := base
	second.Resume = &cp
	resumed, _ := New(testEngine(), second).Run(context.Background(), "/")
	if got := foundPaths(srv.URL, resumed); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("resumed scan: %v\nfull scan:    %v", got, want)
	}
	secondHits := cs.reset()
	resent := 0
	for i := 0; i < p.Done; i++ {
		if secondHits["/"+words[i]] > 0 && words[i] != "w0005" && words[i] != "w0120" {
			// (a hit may be fetched again by the end-of-directory re-check)
			resent++
		}
	}
	if resent > 0 {
		t.Errorf("%d candidate(s) below the done mark were sent again on resume", resent)
	}
	sentAgain := 0
	for _, w := range words[p.Done:] {
		sentAgain += min(secondHits["/"+w], 1)
	}
	if sentAgain != len(words)-p.Done {
		t.Errorf("resume sent %d of the %d remaining candidates", sentAgain, len(words)-p.Done)
	}
}

// Suppressed responses are grouped into clusters with a sample; promoting a
// cluster mid-scan reports its members kept so far and every later response
// that falls into it.
func TestPromoteSuppressedCluster(t *testing.T) {
	_, srv := newCountingServer()
	defer srv.Close()
	words := manyWords(300)
	opts := Options{BaseURL: srv.URL, Wordlist: words, CalibrationN: 6, MaxDepth: 0, TrackSuppressed: true}
	var d *Discoverer
	promotedAt := 0
	var once sync.Once
	opts.OnProgress = func(dir string, done, total, hits int) {
		if done < 100 {
			return
		}
		once.Do(func() {
			cs := d.Clusters()
			if len(cs) == 0 {
				t.Error("no suppressed cluster after 100 responses")
				return
			}
			c := cs[0]
			if c.Stage != analyze.StageShape && c.Stage != analyze.StageShapeSymmetric {
				t.Errorf("largest cluster stage %q", c.Stage)
			}
			if !strings.Contains(string(c.Sample.Body), "could not find") || c.Sample.Status != 200 {
				t.Errorf("sample: %d %q", c.Sample.Status, c.Sample.Body)
			}
			n, ok := d.Promote(c.ID)
			if !ok || n < 90 {
				t.Errorf("Promote = %d, %v; want about 100 members", n, ok)
			}
			if n2, ok := d.Promote(c.ID); !ok || n2 != 0 {
				t.Errorf("promoting twice = %d, %v", n2, ok)
			}
			promotedAt = done
		})
	}
	d = New(testEngine(), opts)
	if _, ok := d.Promote(999); ok {
		t.Error("Promote of an unknown cluster succeeded")
	}
	results, err := d.Run(context.Background(), "/")
	if err != nil {
		t.Fatal(err)
	}
	if promotedAt == 0 {
		t.Fatal("promotion never ran")
	}
	got := foundPaths(srv.URL, results)
	if len(got) != len(words) {
		t.Fatalf("after promotion every word should be reported: got %d of %d", len(got), len(words))
	}
	promoted := 0
	for _, r := range results {
		if r.Verdict.Override == "promoted" {
			promoted++
			if !strings.HasPrefix(r.Verdict.Reason, "promoted from a suppressed cluster") {
				t.Errorf("reason %q", r.Verdict.Reason)
			}
		}
	}
	// w0005 and w0120 are the real pages among these 300 words.
	if promoted != len(words)-2 {
		t.Errorf("%d promoted results, want %d (all but the 2 real pages)", promoted, len(words)-2)
	}
	cs := d.Clusters()
	if !cs[0].Promoted || cs[0].Count != len(words)-2 {
		t.Errorf("cluster after the scan: %+v", cs[0])
	}
	st := d.Stats()
	if st.Responses != int64(len(words)) || st.Hits+st.Suppressed != st.Responses || st.Dir != "/" {
		t.Errorf("stats %+v", st)
	}
}

// Without TrackSuppressed nothing is kept.
func TestSuppressedOffByDefault(t *testing.T) {
	_, srv := newCountingServer()
	defer srv.Close()
	d := New(testEngine(), Options{BaseURL: srv.URL, Wordlist: manyWords(50), CalibrationN: 6})
	d.Run(context.Background(), "/")
	if n := len(d.Clusters()); n != 0 {
		t.Errorf("%d clusters kept without TrackSuppressed", n)
	}
	if st := d.Stats(); st.Responses != 50 {
		t.Errorf("stats still count: %+v", st)
	}
}
