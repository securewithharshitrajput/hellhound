package discover

import (
	"fmt"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/securewithharshitrajput/hellhound/internal/analyze"
	"github.com/securewithharshitrajput/hellhound/internal/engine"
)

// Suppressed clusters: every response calibration (or an operator filter)
// judged uninteresting is counted in a group — same directory, same deciding
// stage, same status, same override — with one sample response and the
// first few hundred members kept. That is what lets an operator see what was
// filtered out and why (-explain-cal, the cluster inspector), and bring a
// whole group back as findings if calibration was wrong about it.

// maxClusterMembers bounds the members kept per cluster for promotion; the
// count goes on beyond it.
const maxClusterMembers = 500

// maxKeptMembers bounds the members kept across all clusters, so a deep
// scan of a large site does not hold every filtered response.
const maxKeptMembers = 20000

// samplePreviewCap bounds the sample body kept per cluster.
const samplePreviewCap = 2048

// Sample is one response kept to show what a cluster looks like.
type Sample struct {
	URL         string
	Status      int
	Length      int
	ContentType string
	Body        []byte // first samplePreviewCap bytes
}

// ClusterSummary describes one group of suppressed responses.
type ClusterSummary struct {
	ID       int
	Dir      string
	Stage    analyze.Stage
	Status   int
	Override string // operator filter that hid it (-fc, -fs, ...), if any
	Count    int
	Verdict  analyze.Verdict // the sample's verdict: why this group was filtered
	Sample   Sample
	Promoted bool
}

type suppressedCluster struct {
	ClusterSummary
	members []Result
}

type suppressedRegistry struct {
	mu       sync.Mutex
	byKey    map[string]*suppressedCluster
	list     []*suppressedCluster
	promoted []Result // members brought back by Promote, not yet returned by Run
	kept     int      // members held across all clusters
}

func clusterKey(dir string, v analyze.Verdict, status int) string {
	return fmt.Sprintf("%s|%s|%d|%s", dir, v.Stage, status, v.Override)
}

// record counts one suppressed response, and reports whether its cluster
// was promoted (so it should be reported after all).
func (s *suppressedRegistry) record(dir, path string, depth int, resp engine.Response, v analyze.Verdict) bool {
	key := clusterKey(dir, v, resp.Status)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byKey == nil {
		s.byKey = map[string]*suppressedCluster{}
	}
	c := s.byKey[key]
	if c == nil {
		ct := resp.Header.Get("Content-Type")
		body := resp.Body
		if len(body) > samplePreviewCap {
			body = body[:samplePreviewCap]
		}
		c = &suppressedCluster{ClusterSummary: ClusterSummary{
			ID: len(s.list) + 1, Dir: dir, Stage: v.Stage, Status: resp.Status, Override: v.Override, Verdict: v,
			Sample: Sample{URL: resp.Req.URL, Status: resp.Status, Length: resp.Length, ContentType: ct, Body: append([]byte(nil), body...)},
		}}
		s.byKey[key] = c
		s.list = append(s.list, c)
	}
	c.Count++
	if c.Promoted {
		return true // reported by the caller, not kept here
	}
	if len(c.members) < maxClusterMembers && s.kept < maxKeptMembers {
		s.kept++
		c.members = append(c.members, Result{URL: resp.Req.URL, Status: resp.Status, Length: resp.Length, Words: resp.Words, Lines: resp.Lines,
			Depth: depth, ContentType: resp.Header.Get("Content-Type"), RedirectTo: resp.RedirectTo, Verdict: v, Request: resp.Req, path: path})
	}
	return false
}

// Clusters returns the suppressed clusters seen so far, largest first.
func (d *Discoverer) Clusters() []ClusterSummary {
	s := &d.suppressed
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ClusterSummary, 0, len(s.list))
	for _, c := range s.list {
		out = append(out, c.ClusterSummary)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out
}

// Promote brings a suppressed cluster back into the findings: its kept
// members are returned by Run, and every later response falling into the
// same cluster is reported as found. It returns how many members were added
// now (at most maxClusterMembers: the rest were only counted), and false if
// no cluster has that id.
func (d *Discoverer) Promote(id int) (int, bool) {
	s := &d.suppressed
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.list {
		if c.ID != id {
			continue
		}
		if c.Promoted {
			return 0, true
		}
		c.Promoted = true
		for _, m := range c.members {
			m.forced = true
			m.Verdict.Override = "promoted"
			m.Verdict.Reason = "promoted from a suppressed cluster — " + m.Verdict.Reason
			s.promoted = append(s.promoted, m)
		}
		n := len(c.members)
		s.kept -= n
		c.members = nil
		return n, true
	}
	return 0, false
}

// takePromoted returns and forgets the members promoted so far.
func (s *suppressedRegistry) takePromoted() []Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.promoted
	s.promoted = nil
	return p
}

// Stats is a live snapshot of a running discovery.
type Stats struct {
	Dir        string // directory being scanned
	Responses  int64  // responses classified
	Hits       int64  // classified as findings
	Suppressed int64  // classified as not found (or hidden by a filter)
	Clusters   int    // suppressed clusters
}

// counters are updated by the scan and read by Stats from another
// goroutine.
type counters struct {
	dir                         atomic.Value // string
	responses, hits, suppressed atomic.Int64
}

// Stats returns a live snapshot (safe to call while Run is running).
func (d *Discoverer) Stats() Stats {
	dir, _ := d.count.dir.Load().(string)
	d.suppressed.mu.Lock()
	n := len(d.suppressed.list)
	d.suppressed.mu.Unlock()
	return Stats{Dir: dir, Responses: d.count.responses.Load(), Hits: d.count.hits.Load(), Suppressed: d.count.suppressed.Load(), Clusters: n}
}
