package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"

	"github.com/securewithharshitrajput/hellhound/internal/analyze"
	"github.com/securewithharshitrajput/hellhound/internal/discover"
	"github.com/securewithharshitrajput/hellhound/internal/tech"
)

func sampleReport() JSONReport {
	rs := []discover.Result{
		{URL: "http://t/admin", Status: 200, Length: 120, Verdict: analyze.Verdict{Interesting: true, Reason: "page", Stage: analyze.StageNoBaselineMatch}},
		{URL: "http://t/old", Status: 301, RedirectTo: "/old/", Verdict: analyze.Verdict{Interesting: true, Reason: "redirect", Stage: analyze.StageNewRedirect}},
		{URL: "http://t/x", Status: 200, Verdict: analyze.Verdict{Interesting: true, Reason: "promoted", Stage: analyze.StageShape, Override: "promoted"}},
	}
	rep := Build("http://t", rs)
	dup := discover.SecurityFinding{Type: "source-map", Severity: "medium", URL: "http://t/app.js.map", Description: "source map exposed"}
	rep.SecurityFindings = []discover.SecurityFinding{
		dup, dup, // the same finding twice: written once
		{Type: "sensitive-file", Severity: "high", URL: "http://t/.env", Description: "env file"},
		{Type: "sensitive-file", Severity: "low", URL: "http://t/package.json", Description: "manifest"},
		{Type: "some-new-type", Severity: "info", URL: "http://t/", Description: "something"},
	}
	rep.Technologies = []tech.Detection{{Name: "Nginx", Version: "1.25.3", Confidence: 100, Categories: []string{"Web server"}, Evidence: []string{"header Server: nginx/1.25.3"}}}
	rep.Suppressed = []JSONSuppressed{{Dir: "/", Status: 404, Count: 4700}}
	return rep
}

func TestSARIFIsValidAndDeduplicated(t *testing.T) {
	var buf bytes.Buffer
	SARIFVersion = "9.9.9"
	if err := WriteSARIF(&buf, sampleReport()); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Version string `json:"version"`
					Rules   []struct {
						ID         string                 `json:"id"`
						Name       string                 `json:"name"`
						Properties map[string]any         `json:"properties"`
						Default    struct{ Level string } `json:"defaultConfiguration"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string            `json:"ruleId"`
				RuleIndex int               `json:"ruleIndex"`
				Level     string            `json:"level"`
				FP        map[string]string `json:"partialFingerprints"`
				Props     map[string]any    `json:"properties"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string } `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
			Properties map[string]any `json:"properties"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 || doc.Runs[0].Tool.Driver.Version != "9.9.9" {
		t.Fatalf("header: %+v", doc)
	}
	run := doc.Runs[0]
	ids := map[string]int{}
	for i, r := range run.Tool.Driver.Rules {
		if _, dup := ids[r.ID]; dup {
			t.Errorf("rule %s listed twice", r.ID)
		}
		ids[r.ID] = i
		if r.Name == "" || r.Default.Level == "" {
			t.Errorf("rule %s incomplete", r.ID)
		}
	}
	if ss := run.Tool.Driver.Rules[ids["hellhound/sensitive-file"]].Properties["security-severity"]; ss != "8.0" {
		t.Errorf("sensitive-file security-severity %v: the worst finding of the type (high) sets it", ss)
	}
	if _, ok := ids["hellhound/some-new-type"]; !ok {
		t.Error("an unknown finding type must still get its own rule")
	}
	fps := map[string]bool{}
	for _, r := range run.Results {
		idx, ok := ids[r.RuleID]
		if !ok || idx != r.RuleIndex {
			t.Errorf("result names rule %s at %d (rules: %v)", r.RuleID, r.RuleIndex, ids)
		}
		switch r.Level {
		case "none", "note", "warning", "error":
		default:
			t.Errorf("invalid level %q", r.Level)
		}
		if len(r.Locations) != 1 || r.Locations[0].PhysicalLocation.ArtifactLocation.URI == "" {
			t.Error("a result needs a location")
		}
		fp := r.FP["hellhound/v1"]
		if fp == "" || fps[fp] {
			t.Errorf("fingerprint %q missing or repeated", fp)
		}
		fps[fp] = true
	}
	if got := len(run.Results); got != 3+4 {
		t.Errorf("%d results, want 7 (3 endpoints + 4 distinct security findings)", got)
	}
	for _, r := range run.Results {
		if r.RuleID == sarifRuleEndpoint && strings.HasSuffix(r.Locations[0].PhysicalLocation.ArtifactLocation.URI, "/admin") && r.Props["confidence"] != "high" {
			t.Errorf("endpoint confidence: %v", r.Props)
		}
	}
	if _, ok := run.Properties["technologies"]; !ok {
		t.Error("technologies missing from run properties")
	}
}

func TestJSONSummaryAndConfidence(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, sampleReport()); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Clusters []struct {
			Representative JSONFinding `json:"representative"`
		} `json:"clusters"`
		Summary      JSONSummary      `json:"summary"`
		Technologies []tech.Detection `json:"technologies"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	s := doc.Summary
	if s.Findings != 3 || s.SecurityFindings != 4 || s.Technologies != 1 || s.SuppressedResponses != 4700 || s.BySeverity["high"] != 1 {
		t.Errorf("summary: %+v", s)
	}
	if s.ByConfidence["high"] != 1 || s.ByConfidence["medium"] != 2 {
		t.Errorf("by confidence: %v", s.ByConfidence)
	}
	for _, c := range doc.Clusters {
		if c.Representative.Stage == "" || c.Representative.Confidence == "" {
			t.Errorf("finding without stage/confidence: %+v", c.Representative)
		}
	}
	if len(doc.Technologies) != 1 || doc.Technologies[0].Version != "1.25.3" {
		t.Errorf("technologies: %+v", doc.Technologies)
	}
}

func TestCSVRowsAreRectangular(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteCSV(&buf, sampleReport()); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, r := range rows[1:] {
		if len(r) != len(rows[0]) {
			t.Errorf("row has %d cells, header %d: %v", len(r), len(rows[0]), r)
		}
		kinds[r[0]]++
	}
	if kinds["endpoint"] != 3 || kinds["security"] != 4 || kinds["technology"] != 1 {
		t.Errorf("rows by kind: %v", kinds)
	}
}

func TestConfidenceLevels(t *testing.T) {
	for v, want := range map[analyze.Verdict]string{
		{Stage: analyze.StageNoBaselineMatch}:             "high",
		{Stage: analyze.StageListedInIndex}:               "high",
		{Stage: analyze.StageNewRedirect}:                 "medium",
		{Stage: analyze.StageUncalibrated}:                "low",
		{Stage: analyze.StageShape, Override: "promoted"}: "medium",
		{}: "",
	} {
		if got := Confidence(v); got != want {
			t.Errorf("%+v: %q, want %q", v, got, want)
		}
	}
}
