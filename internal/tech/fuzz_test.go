package tech

import (
	"net/http"
	"strings"
	"testing"
)

// FuzzRulesLoader: any rules document either fails to load or loads into
// rules that analyse any page without panicking, with confidences in range
// and no cookie value in the evidence.
func FuzzRulesLoader(f *testing.F) {
	for _, s := range []string{
		`{"X": {"cats": [1], "headers": {"Server": "x/([\\d.]+)\\;version:\\1"}, "implies": "Y"}, "Y": {"cookies": {"sid": ""}}}`,
		`{"technologies": {"A": {"html": ["<b>(\\d)\\;version:\\1?yes:no\\;confidence:40", "(?<=x)y"], "excludes": ["B"]}, "B": {"implies": ["A\\;confidence:50"]}}, "categories": {"1": {"name": "CMS"}}}`,
		`{"Z": {"meta": {"generator": "^Z"}, "scriptSrc": "z\\.js", "url": "^https?://", "requires": "Q"}}`,
		`{"W": {"checks": [{"path": "/x", "match": "ok", "status": [200], "severity": "high", "title": "t"}], "words": ["a", ""]}}`,
		`{"loop1": {"implies": "loop2"}, "loop2": {"implies": "loop1"}}`,
		`[]`, `{"": {}}`, `{"x": {"headers": {"": ""}, "cookies": {"": "(.*)\\;version:\\1"}}}`,
	} {
		f.Add([]byte(s), "<html><meta name=generator content='Z 1'><script src=/z.js></script><b>7</b></html>", "x/1.2.3")
	}
	f.Fuzz(func(t *testing.T, doc []byte, html, server string) {
		r := &Rules{}
		if r.Add(doc, "fuzz.json") != nil {
			return
		}
		h := http.Header{}
		h.Set("Server", server)
		h.Add("Set-Cookie", "sid=HELLHOUNDSECRETVALUE; Path=/")
		h.Add("Set-Cookie", "session_"+server+"=HELLHOUNDSECRETVALUE")
		ds := r.Analyze(Page{URL: "http://t.example/", Header: h, Body: []byte(html)})
		for _, d := range ds {
			if d.Confidence < 1 || d.Confidence > 100 {
				t.Fatalf("%s: confidence %d", d.Name, d.Confidence)
			}
			for _, e := range d.Evidence {
				if strings.Contains(e, "HELLHOUNDSECRETVALUE") {
					t.Fatalf("%s: evidence %q holds a cookie value", d.Name, e)
				}
			}
			if strings.Contains(d.Version, "HELLHOUNDSECRETVALUE") {
				t.Fatalf("%s: version %q holds a cookie value", d.Name, d.Version)
			}
			_ = d.String()
		}
		r.Words(ds, 0)
		for _, c := range r.Checks(ds, 0) {
			if !strings.HasPrefix(c.Path, "/") {
				t.Fatalf("check path %q", c.Path)
			}
			c.Confirm(200, []byte(html))
		}
	})
}
