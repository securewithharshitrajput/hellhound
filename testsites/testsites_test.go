package testsites

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSpaDeepCountsOnlyRealWrites(t *testing.T) {
	s, h := NewSpaDeep()
	srv := httptest.NewServer(h)
	defer srv.Close()
	post := func(path, body string) {
		resp, err := http.Post(srv.URL+path, "application/json", strings.NewReader(body))
		if err == nil {
			resp.Body.Close()
		}
	}
	post("/graphql", `{"query":"query IntrospectionQuery { __schema { mutationType { name } } }"}`)
	post("/api/graphql", `{"query":"{ __typename }"}`)
	if n := s.Writes(); n != 0 {
		t.Fatalf("GraphQL queries counted as writes: %v", s.WriteLog())
	}
	post("/graphql", `{"query":"mutation M { markSeen(id: 1) }"}`)
	post("/graphql", `{"query":"# note\nmutation { x }"}`)
	post("/api/telemetry", `{"ev":"boot"}`)
	if got := strings.Join(s.WriteLog(), ","); got != "POST /graphql,POST /graphql,POST /api/telemetry" {
		t.Errorf("writes: %s", got)
	}
}

func TestSpaDeepFallbackAndAssets(t *testing.T) {
	_, h := NewSpaDeep()
	for path, want := range map[string]int{"/": 200, "/no/such/page": 200, "/assets/missing.js": 404, "/api/nope": 404, "/assets/index-4f2a9c.js.map": 200} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != want {
			t.Errorf("%s: %d, want %d", path, rec.Code, want)
		}
	}
}

func TestAuthAppSessions(t *testing.T) {
	a := NewAuthApp(5, 3, 0)
	get := func(path, sid string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		if sid != "" {
			req.AddCookie(&http.Cookie{Name: "sid", Value: sid})
		}
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		return rec
	}
	if rec := get("/billing", ""); rec.Code != 302 || rec.Header().Get("Location") != "/login?next=/billing" {
		t.Fatalf("logged out: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	var renewed string
	for i := 0; i < 5; i++ {
		rec := get("/billing", AuthStartCookie)
		if rec.Code != 200 {
			t.Fatalf("use %d: %d", i+1, rec.Code)
		}
		for _, c := range rec.Result().Cookies() {
			renewed = c.Value
		}
	}
	if renewed == "" {
		t.Fatal("the session was never renewed")
	}
	if get("/billing", AuthStartCookie).Code != 302 {
		t.Error("an unrenewed token must expire after TokenUses")
	}
	if get("/billing", renewed).Code != 200 || get("/logout", renewed).Code != 302 || get("/billing", renewed).Code != 302 || a.Logouts() != 1 {
		t.Error("/logout must end the session")
	}
	a.Reset()
	if get("/nothing-here", AuthStartCookie).Code != 404 {
		t.Error("logged in, an unknown path is a real 404")
	}
	b := NewAuthApp(0, 0, 2)
	a = b
	get("/billing", AuthStartCookie)
	get("/billing", AuthStartCookie)
	if get("/billing", AuthStartCookie).Code != 302 {
		t.Error("ExpireAfter must end the starting session")
	}
}
