package analyze

import (
	"fmt"
	"testing"
)

func TestVerdictCarriesStructuredStage(t *testing.T) {
	c := NewCalibrator()
	var probes []Probe
	for i := 0; i < 6; i++ {
		tok := RandomToken()
		probes = append(probes, Probe{Token: tok, Resp: fakeResp(200, []byte(fmt.Sprintf("<html><body><h1>Page not found</h1><p>We could not find /%s on this server. Please check the address and try again.</p></body></html>", tok)))})
	}
	c.Learn("/", probes)

	miss := c.Classify("/", "/nope", fakeResp(200, []byte("<html><body><h1>Page not found</h1><p>We could not find /nope on this server. Please check the address and try again.</p></body></html>")))
	if miss.Interesting || miss.Stage != StageShape || miss.BaselineStatus != 200 || miss.Threshold != simThreshold || miss.Distance > simThreshold {
		t.Errorf("miss: %+v", miss)
	}
	hit := c.Classify("/", "/admin", fakeResp(200, []byte("<html><body><h1>Admin console</h1><ul><li>Users</li><li>Billing</li><li>Audit log</li></ul></body></html>")))
	if !hit.Interesting || hit.Stage != StageNoBaselineMatch || hit.BaselineStatus != 200 || hit.Distance <= simThreshold {
		t.Errorf("hit should record its distance to the closest baseline: %+v", hit)
	}
	if v := c.Classify("/", "/x", fakeResp(404, nil)); v.Stage != StageNotFoundStatus {
		t.Errorf("404: %+v", v)
	}
	if v := c.Classify("/", "/x", fakeResp(302, nil)); v.Stage != StageNewRedirect {
		t.Errorf("redirect: %+v", v)
	}
	if v := NewCalibrator().Classify("/u", "/u/x", fakeResp(200, []byte("hi"))); v.Stage != StageUncalibrated {
		t.Errorf("uncalibrated: %+v", v)
	}
}

func TestExplain(t *testing.T) {
	cases := []struct {
		v      Verdict
		status int
		want   string
	}{
		{Verdict{Stage: StageShape, BaselineStatus: 200, Distance: 3, Threshold: 8}, 200, "same page shape as the status-200 not-found page (distance 3, same-page limit 8)"},
		{Verdict{Stage: StageNoBaselineMatch, BaselineStatus: 200, Distance: 31, Threshold: 8, JSONDiff: "+id -error"}, 200, "differs from the closest status-200 not-found page (distance 31, same-page limit 8); JSON keys against the not-found answer: +id -error"},
		{Verdict{Stage: StageNoBaselineMatch}, 403, "no not-found probe answered with status 403"},
		{Verdict{Stage: StageVocabulary, NovelRatio: 0.1, NovelLimit: 0.25}, 200, "made of the changing not-found page's own words (10% new words, limit 25%)"},
		{Verdict{Stage: StageNotFoundStatus, Override: "-mc"}, 404, "shown by -mc (calibration: status 404 means not found)"},
		{Verdict{Stage: StageNoBaselineMatch, Override: "-fc"}, 403, "hidden by -fc (calibration: no not-found probe answered with status 403)"},
		{Verdict{Stage: StageJSONStructure, BaselineStatus: 200, FixedFields: 1, Override: "promoted"}, 200, "promoted back into the findings by the operator (calibration: same JSON keys as the status-200 not-found answer, and its 1 fixed value(s) match)"},
	}
	for _, c := range cases {
		if got := Explain(c.v, c.status); got != c.want {
			t.Errorf("Explain(%+v)\n got  %q\n want %q", c.v, got, c.want)
		}
	}
}

func TestJSONDiffOnFinding(t *testing.T) {
	c := NewCalibrator()
	c.Learn("/api", jsonProbes(6, func(tok string, i int) string {
		return fmt.Sprintf(`{"error":"user %s not found","request_id":"%x"}`, tok, i*7919+1<<i)
	}))
	v := c.Classify("/api", "/api/7", fakeResp(200, []byte(`{"id":7,"name":"alice"}`)))
	if !v.Interesting || v.JSONDiff != "+id +name -error -request_id" {
		t.Errorf("JSONDiff = %q (%+v)", v.JSONDiff, v)
	}
	miss := c.Classify("/api", "/api/8", fakeResp(200, []byte(`{"error":"user 8 not found","request_id":"abc"}`)))
	if miss.Stage != StageJSONStructure || miss.FixedFields != 1 {
		t.Errorf("miss: %+v", miss)
	}
}
