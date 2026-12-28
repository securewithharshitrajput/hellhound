package analyze

import (
	"fmt"
	"strings"
	"testing"

	"github.com/securewithharshitrajput/hellhound/internal/engine"
)

var shopWords = []string{"Mug", "Kettle", "Desk", "Lamp", "Rug", "Vase", "Shirt", "Bag", "Belt", "Bowl",
	"Pan", "Tray", "Scarf", "Towel", "Skillet", "Shelf", "Coaster", "Cushion", "Clock", "Stool"}

// shopNotFound is a soft-404 that echoes the path and recommends products.
func shopNotFound(path string, products ...int) engine.Response {
	var li []string
	for _, p := range products {
		li = append(li, fmt.Sprintf("<li>%s Special &ndash; $%d</li>", shopWords[p], 10+p))
	}
	body := fmt.Sprintf(`<h1>Sorry, we couldn't find "%s"</h1><p>Request 3f9a8c7d%04x at 2026-12-28T03:12:45.123+05:30</p><h2>You might like</h2><ul>%s</ul>`,
		path, len(path)*7919%65536, strings.Join(li, "\n"))
	return engine.Response{Status: 200, Body: []byte(body), Length: len(body)}
}

func learnShop(c *Calibrator, dir string, picks [][]int) {
	var probes []Probe
	for i, p := range picks {
		tok := fmt.Sprintf("zq%dnotthere%d", i, len(dir))
		probes = append(probes, Probe{Token: tok, Resp: shopNotFound(joinDir(normalizeDir(dir), tok), p...)})
	}
	c.Learn(dir, probes)
}

// A subdirectory whose not-found page is the root's own takes the root's
// wider vocabulary: a not-found page there that recommends products only
// the root's probes saw is still a not-found page. A real page is still
// reported, and a directory with a different not-found page keeps its own
// words.
func TestSubdirectoryInheritsTheSiteNotFoundVocabulary(t *testing.T) {
	c := NewCalibrator()
	// The root saw every product; /debug's probes saw only the first four.
	var root [][]int
	for i := 0; i < 20; i += 2 {
		root = append(root, []int{i, i + 1, (i + 7) % 20})
	}
	learnShop(c, "/", root)
	learnShop(c, "/debug", [][]int{{0, 1}, {2, 3}, {0, 2, 3}, {1, 3}, {0, 1, 2}, {2, 0}})
	if !c.baselines["/debug"].Unstable() {
		t.Fatal("the test needs /debug to be a dynamic directory")
	}

	unseen := shopNotFound("/debug/views", 12, 15, 17, 19) // products /debug never saw
	if v := c.Classify("/debug", "/debug/views", unseen); v.Interesting {
		t.Errorf("a not-found page with products only the root saw was reported: %s", v.Reason)
	}
	real := engine.Response{Status: 200, Body: []byte(`<h1>Debug toolbar</h1><pre>SQL queries: 14  Cache hits: 3  Template: home.html  Profiler enabled</pre>`)}
	real.Length = len(real.Body)
	if v := c.Classify("/debug", "/debug/toolbar", real); !v.Interesting {
		t.Errorf("a real page was filtered: %s", v.Reason)
	}

	// /legacy runs a different application: its not-found page is not the
	// root's, so the root's words must not widen its model.
	var probes []Probe
	for i := 0; i < 6; i++ {
		tok := fmt.Sprintf("lg%dmissing", i)
		body := fmt.Sprintf("<html><title>Legacy portal</title><b>Error %d</b> resource %s unavailable; portal session %x; contact helpdesk extension %d</html>", 404+i%3, tok, i*977, 100+i)
		probes = append(probes, Probe{Token: tok, Resp: engine.Response{Status: 200, Body: []byte(body), Length: len(body)}})
	}
	c.Learn("/legacy", probes)
	if m := c.baselines["/legacy"].dynamic[200]; m != nil {
		if _, ok := m.vocab["coaster"]; ok {
			t.Error("a directory with its own not-found page took the root's vocabulary")
		}
	}
}
