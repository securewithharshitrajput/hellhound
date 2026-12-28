package discover

import (
	"net/http"
	"sort"
	"strings"
	"testing"
)

// FuzzSourceMap: any body offered as a source map, bundle or inline map is
// either rejected or mined within the limits, and every path it yields is
// one the crawl can safely put in a request line.
func FuzzSourceMap(f *testing.F) {
	for _, s := range []string{
		`{"version":3,"sources":["webpack:///./src/api/users.ts","../node_modules/x/y.js"],"sourcesContent":["fetch('/api/v1/users');import r from './router/routes'",null],"mappings":"AAAA"}`,
		`)]}'` + "\n" + `{"version":3,"sections":[{"map":{"version":3,"sources":["a.js"],"sourcesContent":["axios.get(\"/admin/x\")"],"mappings":""}}]}`,
		`{"version":3,"sources":[" ","\u0000","_N_E/./pages/a.tsx","a/../../../b"],"mappings":null}`,
		`{"version":2}`, `<html></html>`, `{"version":3,"mappings":"","sourcesContent":[1]}`,
		"var a=1;\n//# sourceMappingURL=data:application/json;base64,eyJ2ZXJzaW9uIjozfQ==",
		`__webpack_require__.p="/static/";__webpack_require__.u=e=>"js/"+({1:"about"}[e]||e)+"."+{1:"ab12",2:"cd34"}[e]+".chunk.js"`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		safe := func(what, p string) {
			if strings.ContainsAny(p, "\r\n\x00") {
				t.Fatalf("%s %q could split a request line", what, p)
			}
		}
		if sm, raws, _, ok := mineSourceMap("http://t.example/app.js.map", body); ok {
			if len(sm.Files) > maxMapSources || len(sm.Endpoints) > 200 {
				t.Fatalf("%d files, %d endpoints: over the limits", len(sm.Files), len(sm.Endpoints))
			}
			if !sort.StringsAreSorted(sm.Files) || !sort.StringsAreSorted(sm.Endpoints) {
				t.Fatal("unsorted output")
			}
			for _, f := range sm.Files {
				if f == "" || strings.ContainsAny(f, " \t\r\n") {
					t.Fatalf("file %q", f)
				}
			}
			for _, e := range sm.Endpoints {
				if !strings.HasPrefix(e, "/") {
					t.Fatalf("endpoint %q is not a path", e)
				}
				safe("endpoint", e)
			}
			for _, r := range raws {
				safe("path", r)
			}
			WordsFromSourceMap(sm)
			ClassifySourceMaps([]SourceMap{sm})
		}
		if ref := sourceMapRef(body, http.Header{}); ref != "" {
			if strings.HasPrefix(ref, "data:") {
				parseInlineMap(ref)
			}
		}
		refs := chunkRefs("/static/js/main.js", body)
		if len(refs) > maxChunksPerScript {
			t.Fatalf("%d chunks, over the limit", len(refs))
		}
		for _, r := range refs {
			safe("chunk", r)
		}
	})
}
