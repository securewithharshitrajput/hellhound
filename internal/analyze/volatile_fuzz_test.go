package analyze

import (
	"reflect"
	"testing"
)

// FuzzVolatileMatchesRegex: the hand-written matcher must find exactly what
// volatileRe finds — every match, at the same offsets — on any bytes, and
// FindIndex must agree too.
func FuzzVolatileMatchesRegex(f *testing.F) {
	for _, s := range []string{
		"Request 3f9a8c7d1e2b4a at 2026-12-27T22:12:26.123456789+05:30",
		"2026-12-27T22:12:26.123x 2026-12-27T22:12:26Zq 2026-12-27 22:12:26-08:00",
		"2026-12-27T22:12:26.1234z5 2026-12-27t22:12:26.+05:30 2026-12-27T22:12",
		"550e8400-e29b-41d4-a716-446655440000 x550E8400-E29B-41D4-A716-446655440000y",
		"deadbeef_ abcdef0 abcdeg 123456 1234567a 12345 _123456 \xff123456\xfe",
		"20261227 2026-1-27 9999-99-99T99:99:99.9+99:99 é2026-12-27é",
		"0000-00-00T00:00:00+00:0 0000-00-00T00:00:00.+00:00",
		"",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		want := volatileRe.FindAllIndex(b, -1)
		got := volatileFindAll(b)
		if len(want) != 0 || len(got) != 0 {
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%q\n fast:  %v\n regex: %v", b, got, want)
			}
		}
		if w, g := volatileRe.FindIndex(b), volatileFind(b); !reflect.DeepEqual(g, w) {
			t.Fatalf("FindIndex %q\n fast:  %v\n regex: %v", b, g, w)
		}
	})
}

func TestVolatileMatchesRegexOnKnownShapes(t *testing.T) {
	for _, s := range []string{
		"at 2026-12-27T22:12:26.123456789+05:30.",
		"2026-12-27T22:12:26.12a",
		"2026-12-27 22:12:26",
		"2026-12-27_",
		"id=abcdef12;",
		"x0123456789abcdef",
		"550e8400-e29b-41d4-a716-446655440000",
	} {
		if got, want := volatileFindAll([]byte(s)), volatileRe.FindAllIndex([]byte(s), -1); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: fast %v, regex %v", s, got, want)
		}
	}
}
