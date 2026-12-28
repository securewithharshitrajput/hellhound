package report

import (
	"fmt"
	"io"

	"github.com/securewithharshitrajput/hellhound/internal/analyze"
	"github.com/securewithharshitrajput/hellhound/internal/discover"
	"github.com/securewithharshitrajput/hellhound/internal/style"
)

// -explain-cal: why each finding was reported, and what calibration (or an
// operator filter) took out of the results, so the filtering can be checked
// rather than trusted.

// JSONCalibration is a verdict's calibration evidence.
type JSONCalibration struct {
	Stage          analyze.Stage `json:"stage"`
	Explanation    string        `json:"explanation"`
	BaselineStatus int           `json:"baseline_status,omitempty"`
	Distance       int           `json:"distance,omitempty"`
	Threshold      int           `json:"threshold,omitempty"`
	NovelRatio     float64       `json:"novel_ratio,omitempty"`
	NovelLimit     float64       `json:"novel_limit,omitempty"`
	FixedFields    int           `json:"fixed_fields,omitempty"`
	JSONDiff       string        `json:"json_diff,omitempty"`
	Override       string        `json:"override,omitempty"`
}

// CalibrationOf converts a verdict (of a response with status) to its
// report form.
func CalibrationOf(v analyze.Verdict, status int) *JSONCalibration {
	return &JSONCalibration{
		Stage: v.Stage, Explanation: Clean(analyze.Explain(v, status)), BaselineStatus: v.BaselineStatus,
		Distance: v.Distance, Threshold: v.Threshold, NovelRatio: v.NovelRatio, NovelLimit: v.NovelLimit,
		FixedFields: v.FixedFields, JSONDiff: Clean(v.JSONDiff), Override: v.Override,
	}
}

// JSONSuppressed is one cluster of responses that were filtered out.
type JSONSuppressed struct {
	Dir         string           `json:"dir"`
	Status      int              `json:"status"`
	Count       int              `json:"count"`
	SampleURL   string           `json:"sample_url"`
	Promoted    bool             `json:"promoted,omitempty"`
	Calibration *JSONCalibration `json:"calibration"`
}

// AddCalibration attaches each finding's calibration evidence (from
// results, matched by URL) and the suppressed clusters to the report.
func (r *JSONReport) AddCalibration(results []discover.Result, clusters []discover.ClusterSummary) {
	byURL := make(map[string]discover.Result, len(results))
	for _, res := range results {
		byURL[Clean(res.URL)] = res
	}
	set := func(f *JSONFinding) {
		if res, ok := byURL[f.URL]; ok {
			f.Calibration = CalibrationOf(res.Verdict, res.Status)
		}
	}
	for i := range r.Clusters {
		set(&r.Clusters[i].Representative)
		for j := range r.Clusters[i].Members {
			set(&r.Clusters[i].Members[j])
		}
	}
	r.Suppressed = nil
	for _, c := range clusters {
		r.Suppressed = append(r.Suppressed, JSONSuppressed{
			Dir: Clean(c.Dir), Status: c.Status, Count: c.Count, SampleURL: Clean(c.Sample.URL), Promoted: c.Promoted,
			Calibration: CalibrationOf(c.Verdict, c.Status),
		})
	}
}

// maxExplainedPerCluster bounds the findings explained per group of
// similar findings in the text output.
const maxExplainedPerCluster = 10

// maxSuppressedShown bounds the suppressed clusters listed in the text
// summary; the JSON report has all of them.
const maxSuppressedShown = 15

// WriteExplain prints, after the findings, why each finding was reported
// and a compact summary of what was filtered out.
func WriteExplain(w io.Writer, r JSONReport) {
	o := style.Out
	if len(r.Clusters) > 0 {
		fmt.Fprintf(w, "\n%s %s\n", o.Section("calibration"), o.Bold("why each finding was reported:"))
		for _, c := range r.Clusters {
			members := c.Members
			if len(members) == 0 {
				members = []JSONFinding{c.Representative}
			}
			for i, f := range members {
				if i == maxExplainedPerCluster {
					fmt.Fprintf(w, "  %s\n", o.Grey(fmt.Sprintf("+ %d similar finding(s) — every one is explained in the JSON report (-json)", len(members)-i)))
					break
				}
				if f.Calibration == nil {
					continue
				}
				fmt.Fprintf(w, "  %s %s\n        %s\n", o.Status(f.Status), f.URL, f.Calibration.Explanation)
			}
		}
	}
	if len(r.Suppressed) == 0 {
		return
	}
	total := 0
	for _, s := range r.Suppressed {
		total += s.Count
	}
	fmt.Fprintf(w, "\n%s %s\n", o.Section("suppressed"), o.Bold(fmt.Sprintf("%d response(s) filtered out, in %d group(s):", total, len(r.Suppressed))))
	for i, s := range r.Suppressed {
		if i == maxSuppressedShown {
			fmt.Fprintf(w, "  %s\n", o.Grey(fmt.Sprintf("+ %d more group(s) in the JSON report (-json)", len(r.Suppressed)-maxSuppressedShown)))
			break
		}
		tag := ""
		if s.Promoted {
			tag = o.Yellow(" [promoted]")
		}
		fmt.Fprintf(w, "  %6d × %s in %s%s\n         %s\n         %s %s\n", s.Count, o.Status(s.Status), s.Dir, tag,
			s.Calibration.Explanation, o.Grey("e.g."), s.SampleURL)
	}
}
