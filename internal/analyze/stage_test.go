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
