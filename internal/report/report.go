// Package report renders discovery results as JSON and as a clustered
// human-readable summary (the de-duplicated view: one line per distinct
// template/shape, with a member count, instead of one line per hit).
package report

import (
	"github.com/securewithharshitrajput/hellhound/internal/style"
	"sort"

	"encoding/json"
	"fmt"
	"io"

	"github.com/securewithharshitrajput/hellhound/internal/analyze"
	"github.com/securewithharshitrajput/hellhound/internal/discover"
	"github.com/securewithharshitrajput/hellhound/internal/tech"
)

// JSONFinding is the wire format for one discovery result.
type JSONFinding struct {
	URL    string `json:"url"`
	Status int    `json:"status"`
	Length int    `json:"length"`
	Words  int    `json:"words"`
	Lines  int    `json:"lines"`
	Depth  int    `json:"depth"`
	Reason string `json:"reason"`
	// Stage is the calibration check that decided the finding, and
	// Confidence how sure that makes it (high, medium, low) that the path
	// is a real resource and not a variant of the not-found answer.
	Stage      analyze.Stage `json:"stage,omitempty"`
	Confidence string        `json:"confidence,omitempty"`
	// Calibration is set with -explain-cal.
	Calibration *JSONCalibration `json:"calibration,omitempty"`
}

// JSONCluster groups near-duplicate findings under one representative.
type JSONCluster struct {
	Representative JSONFinding   `json:"representative"`
	MemberCount    int           `json:"member_count"`
	Members        []JSONFinding `json:"members,omitempty"`
}

// JSONReport is the full output document.
type JSONReport struct {
	Target           string                     `json:"target"`
	Total            int                        `json:"total_findings"`
	Clusters         []JSONCluster              `json:"clusters"`
	SecurityFindings []discover.SecurityFinding `json:"security_findings,omitempty"`
	// Known are fuzzing hits the site itself links to (sitemap, crawl,
	// homepage). The terminal summary hides them; machine output keeps them.
	Known []JSONFinding `json:"known,omitempty"`
	// Crawl is every URL reached by following the site's links.
	Crawl []JSONCrawl `json:"crawl,omitempty"`
	// Forms are the forms the crawl saw (described, never submitted).
	Forms []discover.Form `json:"forms,omitempty"`
	// Routes are client-side routes defined in the site's JavaScript.
	Routes []string `json:"routes,omitempty"`
	// Passive are archived URLs (-passive) that still answer on the site.
	Passive []discover.PassiveLive `json:"passive,omitempty"`
	// Suppressed are the clusters of responses filtered out (-explain-cal).
	Suppressed []JSONSuppressed `json:"suppressed,omitempty"`
	// APICalls are the background requests rendered pages made (-render).
	APICalls []discover.BrowserRequest `json:"api_calls,omitempty"`
	// SourceMaps are the exposed source maps the crawl read.
	SourceMaps []discover.SourceMap `json:"source_maps,omitempty"`
	// Technologies are the stacks the target runs, with confidence and
	// evidence.
	Technologies []tech.Detection `json:"technologies,omitempty"`
	// Summary is filled in when the report is written.
	Summary *JSONSummary `json:"summary,omitempty"`
}

// AddCrawlStats records what the browser and the bundle miner found.
func (r *JSONReport) AddCrawlStats(s discover.CrawlStats) {
	for _, c := range s.APICalls {
		c.URL, c.Route = Clean(c.URL), Clean(c.Route)
		r.APICalls = append(r.APICalls, c)
	}
	for _, m := range s.SourceMaps {
		m.URL = Clean(m.URL)
		for i := range m.Files {
			m.Files[i] = Clean(m.Files[i])
		}
		for i := range m.Endpoints {
			m.Endpoints[i] = Clean(m.Endpoints[i])
		}
		r.SourceMaps = append(r.SourceMaps, m)
	}
}

// JSONCrawl is one crawled URL.
type JSONCrawl struct {
	URL    string `json:"url"`
	Status int    `json:"status"`
	Depth  int    `json:"depth"`
}

// AddCrawl records crawled URLs and forms in the report.
func (r *JSONReport) AddCrawl(crawl []discover.CrawlResult, forms []discover.Form) {
	for _, c := range crawl {
		r.Crawl = append(r.Crawl, JSONCrawl{URL: Clean(c.URL), Status: c.Status, Depth: c.Depth})
	}
	r.Forms = forms
}

// AddKnown records the hits that are pages the site already publishes.
// They are listed by URL, so the report does not depend on the order the
// answers arrived in.
func (r *JSONReport) AddKnown(results []discover.Result) {
	results = append([]discover.Result(nil), results...)
	sort.SliceStable(results, func(i, j int) bool { return results[i].URL < results[j].URL })
	for _, k := range results {
		r.Known = append(r.Known, toJSONFinding(k))
	}
}

func toJSONFinding(r discover.Result) JSONFinding {
	return JSONFinding{
		URL: Clean(r.URL), Status: r.Status, Length: r.Length,
		Words: r.Words, Lines: r.Lines, Depth: r.Depth,
		Reason: Clean(r.Verdict.Reason),
		Stage:  r.Verdict.Stage, Confidence: Confidence(r.Verdict),
	}
}

// Confidence rates a finding from its verdict: high when the answer
// matches no not-found shape at all (or a directory listing names it),
// medium for a redirect no not-found probe produced or a cluster the
// operator promoted, low when the directory had no calibration baseline.
func Confidence(v analyze.Verdict) string {
	switch {
	case v.Override == "promoted":
		return "medium"
	case v.Stage == analyze.StageNoBaselineMatch, v.Stage == analyze.StageListedInIndex:
		return "high"
	case v.Stage == analyze.StageNewRedirect:
		return "medium"
	case v.Stage == analyze.StageUncalibrated:
		return "low"
	case v.Stage == "":
		return ""
	}
	return "medium"
}

// JSONSummary counts what the report holds.
type JSONSummary struct {
	Findings            int            `json:"findings"`
	Clusters            int            `json:"clusters"`
	ByConfidence        map[string]int `json:"by_confidence,omitempty"`
	SecurityFindings    int            `json:"security_findings"`
	BySeverity          map[string]int `json:"by_severity,omitempty"`
	Technologies        int            `json:"technologies"`
	SuppressedClusters  int            `json:"suppressed_clusters,omitempty"`
	SuppressedResponses int            `json:"suppressed_responses,omitempty"`
}

// Summarize counts the report's contents.
func Summarize(r JSONReport) JSONSummary {
	s := JSONSummary{Findings: r.Total, Clusters: len(r.Clusters), SecurityFindings: len(r.SecurityFindings), Technologies: len(r.Technologies)}
	for _, c := range r.Clusters {
		members := c.Members
		if len(members) == 0 {
			members = []JSONFinding{c.Representative}
		}
		for _, m := range members {
			if m.Confidence != "" {
				if s.ByConfidence == nil {
					s.ByConfidence = map[string]int{}
				}
				s.ByConfidence[m.Confidence]++
			}
		}
	}
	for _, f := range r.SecurityFindings {
		if s.BySeverity == nil {
			s.BySeverity = map[string]int{}
		}
		s.BySeverity[f.Severity]++
	}
	for _, c := range r.Suppressed {
		s.SuppressedClusters++
		s.SuppressedResponses += c.Count
	}
	return s
}

// Build converts raw discovery results into a clustered report, grouping
// near-duplicate bodies via analyze.ClusterFindings so a templated section
// rendered hundreds of times collapses to one entry with a count — this is
// the "advance over ffuf" payoff: the operator reads N clusters, not N
// thousand near-identical lines.
func Build(target string, results []discover.Result) JSONReport {
	findings := make([]analyze.Finding, len(results))
	resultByURL := make(map[string]discover.Result, len(results))
	for i, r := range results {
		findings[i] = analyze.Finding{
			URL: r.URL, Status: r.Status, Length: r.Length,
			Words: r.Words, Lines: r.Lines, Verdict: r.Verdict,
		}
		resultByURL[r.URL] = r
	}
	// analyze.ClusterFindings groups by body shape; we keep a URL->Result
	// side map because discover.Result carries Depth, which analyze.Finding
	// deliberately doesn't need to know about.
	clusters := analyze.ClusterFindings(findings)

	out := JSONReport{Target: target, Total: len(results)}
	for _, c := range clusters {
		// Responses arrive in whatever order the network delivers them, so
		// "first seen" would make the report differ between identical
		// runs. Order members by URL and let the shortest URL represent
		// the cluster: "/admin" rather than "/admin?x=1" or "/admin.bak".
		members := make([]string, 0, len(c.Members))
		for _, m := range c.Members {
			members = append(members, m.URL)
		}
		if len(members) == 0 {
			members = append(members, c.Representative.URL)
		}
		sort.Slice(members, func(i, j int) bool { return urlLess(members[i], members[j]) })
		jc := JSONCluster{
			Representative: toJSONFinding(resultByURL[members[0]]),
			MemberCount:    len(members),
		}
		if len(members) > 1 {
			for _, u := range members {
				jc.Members = append(jc.Members, toJSONFinding(resultByURL[u]))
			}
		}
		out.Clusters = append(out.Clusters, jc)
	}
	sort.SliceStable(out.Clusters, func(i, j int) bool {
		if out.Clusters[i].MemberCount != out.Clusters[j].MemberCount {
			return out.Clusters[i].MemberCount > out.Clusters[j].MemberCount
		}
		return out.Clusters[i].Representative.URL < out.Clusters[j].Representative.URL
	})
	return out
}

// WriteJSON writes the report as indented JSON.
func WriteJSON(w io.Writer, r JSONReport) error {
	r.SecurityFindings = CleanFindings(r.SecurityFindings)
	s := Summarize(r)
	r.Summary = &s
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteSummary writes a compact, human-readable cluster summary — the
// "read this in ten seconds" view.
func WriteSummary(w io.Writer, r JSONReport) {
	o := style.Out
	fmt.Fprintf(w, "%s %s for %s\n\n", o.Orange("hellhound:"), o.Bold(fmt.Sprintf("%d findings in %d cluster(s)", r.Total, len(r.Clusters))), r.Target)
	for _, c := range r.Clusters {
		tag := ""
		if c.MemberCount > 1 {
			tag = o.Grey(fmt.Sprintf(" (+%d similar)", c.MemberCount-1))
		}
		fmt.Fprintf(w, "  %s %-60s %s %s%s\n", o.Status(c.Representative.Status), c.Representative.URL, o.Grey(fmt.Sprintf("len=%-6d", c.Representative.Length)), reasonStyle(o, c.Representative.Status, c.Representative.Reason), tag)
	}
	WriteSecuritySummary(w, r.SecurityFindings)
}

// WriteSecuritySummary prints the Tier-A findings grouped by type, sorted
// so high-severity shows up at the top. The eye-catching marker makes these
// trivially distinguishable from the plain discovery hits above.
func WriteSecuritySummary(w io.Writer, findings []discover.SecurityFinding) {
	if len(findings) == 0 {
		return
	}
	// highest severity first, then group by type for readability
	sorted := make([]discover.SecurityFinding, len(findings))
	copy(sorted, findings)
	sort.SliceStable(sorted, func(i, j int) bool {
		ri := discover.SeverityRank(sorted[i].Severity)
		rj := discover.SeverityRank(sorted[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if sorted[i].Type != sorted[j].Type {
			return sorted[i].Type < sorted[j].Type
		}
		return sorted[i].URL < sorted[j].URL
	})

	sorted = CleanFindings(sorted)
	o := style.Out
	fmt.Fprintf(w, "\n%s %s\n", o.Section("security"), o.Bold(fmt.Sprintf("%d finding(s):", len(sorted))))
	for _, f := range sorted {
		fmt.Fprintf(w, "  %s %s  %s\n", o.Severity(f.Severity), o.Bold(f.Type), f.URL)
		fmt.Fprintf(w, "        %s\n", f.Description)
		if f.Evidence != "" {
			ev := f.Evidence
			if len(ev) > 100 {
				ev = ev[:97] + "..."
			}
			fmt.Fprintf(w, "        %s %s\n", o.Grey("evidence:"), o.Cyan(ev))
		}
	}
}

// reasonStyle tints a finding's explanation to match its status: server
// errors red, protected paths yellow, everything else unchanged.
func reasonStyle(o style.Palette, status int, reason string) string {
	switch {
	case status >= 500:
		return o.Red(reason)
	case status == 401 || status == 403:
		return o.Yellow(reason)
	}
	return reason
}

// urlLess orders URLs shortest first, then alphabetically.
func urlLess(a, b string) bool {
	if len(a) != len(b) {
		return len(a) < len(b)
	}
	return a < b
}
