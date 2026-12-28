package analyze

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/securewithharshitrajput/hellhound/internal/engine"
)

func fakeResp(status int, body []byte) engine.Response {
	return engine.Response{Status: status, Body: body, Length: len(body)}
}

// FuzzSimHash feeds arbitrary byte sequences (including invalid UTF-8,
// binary garbage, huge repeated runs) into SimHash + Normalize to catch
// panics that curated test cases wouldn't think to try — a real target can
// return anything, including deliberately malformed bytes from a probe
// that's hostile to the scanner itself.
func FuzzSimHash(f *testing.F) {
	seeds := [][]byte{
		{},
		[]byte("hello world"),
		[]byte("\x00\x01\x02\xff\xfe"),
		[]byte(string([]byte{0xc0, 0xaf})), // invalid UTF-8 continuation
		[]byte("<html>日本語 テスト</html>"),
		[]byte("admin administrator administration"),
		[]byte("a"),
		{0xff},
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("SimHash panicked on input %q: %v", body, r)
			}
		}()
		h := SimHash(body)
		_ = h
		// Determinism: same input must always produce the same hash.
		h2 := SimHash(body)
		if h != h2 {
			t.Errorf("SimHash is non-deterministic for input %q: %d != %d", body, h, h2)
		}
	})
}

// FuzzNormalizeWithRedaction specifically fuzzes the redaction path (extra
// tokens to strip) since that's where the boundedPattern regex construction
// happens per-call from caller-supplied strings — a candidate wordlist
// word, fully attacker/operator controlled, becomes a regex pattern
// fragment. A hostile or just weird word (regex metacharacters, extremely
// long strings, empty string, unicode) must never panic or hang.
func FuzzNormalizeWithRedaction(f *testing.F) {
	type seed struct {
		body  string
		extra string
	}
	seeds := []seed{
		{"hello world", "admin"},
		{"test", ""},
		{"test", "."},
		{"test", "(.*)"},
		{"test", "[a-z"},       // unterminated char class
		{"test", "\\"},         // trailing backslash
		{"test", "a{1000000}"}, // regex quantifier bomb attempt
		{"", ""},
	}
	for _, s := range seeds {
		f.Add(s.body, s.extra)
	}
	f.Fuzz(func(t *testing.T, body, extra string) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("Normalize panicked on body=%q extra=%q: %v", body, extra, r)
			}
		}()
		_ = Normalize([]byte(body), extra)
	})
}

// FuzzClassify exercises Calibrate->Learn->Classify end to end with
// arbitrary status codes and bodies, checking only that it never panics.
func FuzzClassify(f *testing.F) {
	f.Add(200, []byte("hello"), 200, []byte("world"))
	f.Add(404, []byte(""), 500, []byte("\x00\xff"))
	f.Add(0, []byte("x"), -1, []byte("y"))

	f.Fuzz(func(t *testing.T, calibStatus int, calibBody []byte, realStatus int, realBody []byte) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("calibrate/classify panicked: calibStatus=%d calibBody=%q realStatus=%d realBody=%q: %v",
					calibStatus, calibBody, realStatus, realBody, r)
			}
		}()
		c := NewCalibrator()
		probes := []Probe{
			{Token: "aaa", Resp: fakeResp(calibStatus, calibBody)},
			{Token: "bbb", Resp: fakeResp(calibStatus, calibBody)},
		}
		c.Learn("/", probes)
		_ = c.Classify("/", "/candidate", fakeResp(realStatus, realBody))
	})
}

// FuzzNormalizeMatchesRegex: the byte-search redaction must produce exactly
// what the original single combined regex produces, for ASCII words (the
// path the fast code takes). Any difference is a behaviour change.
func FuzzNormalizeMatchesRegex(f *testing.F) {
	for _, s := range [][3]string{
		{"Contact your administrator. admin! /admin page", "/admin", "admin"},
		{"Server time: 2026-10-27T17:51:42+05:30 id 05", "/05", "05"},
		{"could not find /004cc4 ref 9793bb1f", "/004cc4", "004cc4"},
		{"<a href=x>admin</a> admin> ADMIN", "/admin", "admin"},
		{"aaaa aaa /aa/aa", "/aa", "aa"},
		{"x-12-27T22:12:26.123456789+05:30 2026-12-27T22:12:26.123456789+05:30", "/2026", "2026"},
		{"deadbeef1234 /deadbeef1234/", "/deadbeef1234", "deadbeef1234"},
		{"", "/x", "x"},
	} {
		f.Add(s[0], s[1], s[2])
	}
	f.Fuzz(func(t *testing.T, body, a, b string) {
		needles := []string{}
		for _, n := range []string{a, b} {
			n = strings.TrimSpace(n)
			if n == "" {
				continue
			}
			if !isASCII(n) || !utf8.ValidString(n) {
				return // the fast path does not handle these; Normalize falls back to the regex
			}
			needles = append(needles, n)
		}
		if len(needles) == 0 || !isASCII(body) {
			return
		}
		got := applyRedactions([]byte(body), redactionMatches([]byte(body), needles))
		want := normalizeRegex([]byte(body), needles)
		if string(got) != string(want) {
			t.Fatalf("body=%q needles=%q\n fast:  %q\n regex: %q", body, needles, got, want)
		}
	})
}

// FuzzStoredVariantHashIsExact: when the candidate's word does not occur in
// a stored not-found body, re-hashing that body with the word redacted must
// give exactly the stored hash — the shortcut Classify takes.
func FuzzStoredVariantHashIsExact(f *testing.F) {
	f.Add("<p>Sorry, we couldn't find /zzabczz at 2026-12-27T10:00:00Z</p>", "zzabczz", "/admin", "admin")
	f.Add("Request 3f9a8c7d1e2b4a — page /tok missing", "tok", "/x", "x")
	f.Fuzz(func(t *testing.T, body, tok, path, word string) {
		probePath := "/" + tok
		low := asciiLower([]byte(body))
		needles := lowerNeedles(path, word)
		if needles == nil || len(needles) == 0 || containsAny(low, needles) {
			return // the shortcut is not taken here
		}
		stored := SimHash([]byte(body), probePath, tok)
		full := SimHash([]byte(body), probePath, tok, path, word)
		if stored != full {
			t.Fatalf("body=%q tok=%q path=%q word=%q: stored %x != full %x", body, tok, path, word, stored, full)
		}
	})
}
