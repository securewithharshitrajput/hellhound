package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/securewithharshitrajput/hellhound/internal/analyze"
	"github.com/securewithharshitrajput/hellhound/internal/discover"
	"github.com/securewithharshitrajput/hellhound/internal/style"
)

func TestExplainCalOutput(t *testing.T) {
	style.Out = style.Palette{} // no colour
	results := []discover.Result{
		{URL: "http://t/admin", Status: 200, Length: 900, Verdict: analyze.Verdict{Interesting: true, Reason: "x",
			Stage: analyze.StageNoBaselineMatch, BaselineStatus: 200, Distance: 27, Threshold: 8}},
		{URL: "http://t/api/user/7", Status: 200, Length: 40, Verdict: analyze.Verdict{Interesting: true, Reason: "y",
			Stage: analyze.StageNoBaselineMatch, BaselineStatus: 200, Distance: 19, Threshold: 8, JSONDiff: "+id +name -error"}},
	}
	clusters := []discover.ClusterSummary{{ID: 1, Dir: "/", Status: 200, Count: 4700, Stage: analyze.StageVocabulary,
		Verdict: analyze.Verdict{Stage: analyze.StageVocabulary, NovelRatio: 0.04, NovelLimit: 0.25},
		Sample:  discover.Sample{URL: "http://t/qqq"}}}

	plain := Build("http://t", results)
	var js bytes.Buffer
	WriteJSON(&js, plain)
	if strings.Contains(js.String(), "calibration") || strings.Contains(js.String(), "suppressed") {
		t.Error("without -explain-cal the JSON report must not change")
	}

	rep := Build("http://t", results)
	rep.AddCalibration(results, clusters)
	var out bytes.Buffer
	WriteExplain(&out, rep)
	text := out.String()
	for _, want := range []string{
		"why each finding was reported",
		"http://t/admin\n        differs from the closest status-200 not-found page (distance 27, same-page limit 8)",
		"JSON keys against the not-found answer: +id +name -error",
		"4700 response(s) filtered out, in 1 group(s)",
		"made of the changing not-found page's own words (4% new words, limit 25%)",
		"e.g. http://t/qqq",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("explain output lacks %q:\n%s", want, text)
		}
	}
	js.Reset()
	WriteJSON(&js, rep)
	var back struct {
		Clusters []struct {
			Representative struct {
				Calibration *JSONCalibration `json:"calibration"`
			} `json:"representative"`
		} `json:"clusters"`
		Suppressed []JSONSuppressed `json:"suppressed"`
	}
	if err := json.Unmarshal(js.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if len(back.Clusters) == 0 || back.Clusters[0].Representative.Calibration == nil || back.Clusters[0].Representative.Calibration.Threshold != 8 {
		t.Errorf("JSON findings lack calibration: %s", js.String())
	}
	if len(back.Suppressed) != 1 || back.Suppressed[0].Count != 4700 || back.Suppressed[0].Calibration.Stage != analyze.StageVocabulary {
		t.Errorf("JSON suppressed: %+v", back.Suppressed)
	}
}
