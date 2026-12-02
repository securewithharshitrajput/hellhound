package analyze

import (
	"fmt"
	"testing"

	"github.com/securewithharshitrajput/hellhound/internal/engine"
)

func jsonProbes(n int, body func(tok string, i int) string) []Probe {
	ps := make([]Probe, n)
	for i := range ps {
		tok := RandomToken()
		b := body(tok, i)
		ps[i] = Probe{Token: tok, Resp: engine.Response{Status: 200, Body: []byte(b), Length: len(b)}}
	}
	return ps
}

func TestJSONMissWithChangingFields(t *testing.T) {
	c := NewCalibrator()
	c.Learn("/api", jsonProbes(6, func(tok string, i int) string {
		return fmt.Sprintf(`{"error":"user %s not found","request_id":"%x","ts":%d}`, tok, i*7919+1<<i, 1700000000+i)
	}))
	miss := `{"error":"user 55 not found","request_id":"abc123def","ts":1700009999}`
	if v := c.Classify("/api", "/api/55", fakeResp(200, []byte(miss))); v.Interesting {
		t.Errorf("JSON miss with new id/ts reported: %s", v.Reason)
	}
	hit := `{"id":55,"name":"alice","email":"a@example.com"}`
	if v := c.Classify("/api", "/api/55", fakeResp(200, []byte(hit))); !v.Interesting {
		t.Errorf("JSON hit with another structure hidden: %s", v.Reason)
	}
}

// Same keys, different fixed value: a hit, not a miss.
func TestJSONSameKeysDifferentFixedValue(t *testing.T) {
	c := NewCalibrator()
	c.Learn("/", jsonProbes(6, func(tok string, i int) string {
		return fmt.Sprintf(`{"found":false,"query":"%s","took_ms":%d}`, tok, 3+i)
	}))
	if v := c.Classify("/", "/x", fakeResp(200, []byte(`{"found":false,"query":"x","took_ms":12}`))); v.Interesting {
		t.Errorf("miss reported: %s", v.Reason)
	}
	if v := c.Classify("/", "/admin", fakeResp(200, []byte(`{"found":true,"query":"admin","took_ms":4}`))); !v.Interesting {
		t.Errorf(`{"found":true} hidden as a miss: %s`, v.Reason)
	}
}

// A word that also occurs in a fixed value must not turn a miss into a hit.
func TestJSONWordCollidingWithFixedValue(t *testing.T) {
	c := NewCalibrator()
	c.Learn("/", jsonProbes(6, func(tok string, i int) string {
		return fmt.Sprintf(`{"message":"user not found: %s","id":"%d"}`, tok, i*31)
	}))
	if v := c.Classify("/", "/user", fakeResp(200, []byte(`{"message":"user not found: user","id":"99"}`))); v.Interesting {
		t.Errorf("word colliding with fixed text reported: %s", v.Reason)
	}
}

func TestFlattenJSONArraysShareStructure(t *testing.T) {
	a, _, ok1 := flattenJSON([]byte(`{"items":[{"id":1},{"id":2}]}`))
	b, _, ok2 := flattenJSON([]byte(`{"items":[{"id":3}]}`))
	if !ok1 || !ok2 || a != b {
		t.Errorf("lists of different length should share structure: %q vs %q", a, b)
	}
	if _, _, ok := flattenJSON([]byte(`<html>not json</html>`)); ok {
		t.Error("HTML parsed as JSON")
	}
}
