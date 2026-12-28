package analyze

import "testing"

// A realistic soft-404 body: echoed path, request id, RFC 3339 timestamp.
var benchBody = []byte(`<!doctype html><html><head><title>Not found – Shop</title></head><body><h1>Sorry, we couldn't find "/backup-old"</h1><p>Request 3f9a8c7d1e2b4a at 2026-12-27T22:12:26.123456789+05:30</p><h2>You might like</h2><ul><li>Blue Mug &ndash; $34</li>
<li>Oak Desk &ndash; $120</li>
<li>Silk Scarf &ndash; $18</li></ul></body></html>`)

func BenchmarkSimHash(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		SimHash(benchBody, "/backup-old", "backup-old")
	}
}

func BenchmarkNormalizeNoExtras(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		Normalize(benchBody)
	}
}
