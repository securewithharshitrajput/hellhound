package auth

import (
	"strings"
	"testing"
)

// FuzzParse: any profile file either fails to parse or yields profiles
// whose request headers cannot smuggle a second header or line, and whose
// description names what they carry without repeating a secret.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"[work]\ncookie = sid=abc123; theme=dark\nbearer = tok\ncheck = /me\n",
		"basic = reader:pa:ss\nheader = X-Api-Key: k\nlogin = /auth/start\n",
		"[a]\n[b]\ncookie=\n[a]\nbearer = x\r\nheader = A: b\rC: d\n",
		"# comment\n; other\n[ ]\n=\nheader = : v\nheader = X-Y:\n",
		"bearer = $NO_SUCH_HELLHOUND_VAR\n",
		"cookie = a=b; =c; d\n",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		profiles, order, err := Parse(strings.NewReader(s))
		if err != nil {
			return
		}
		if len(order) != len(profiles) {
			t.Fatalf("order %q lists %d profiles, map has %d", order, len(order), len(profiles))
		}
		for _, name := range order {
			p := profiles[name]
			if p == nil {
				t.Fatalf("profile %q is in the order but not the map", name)
			}
			for _, with := range []bool{true, false} {
				for k, v := range p.HeaderMap(with) {
					if k == "" || strings.ContainsAny(k, "\r\n\x00: ") || strings.ContainsAny(v, "\r\n\x00") {
						t.Fatalf("header %q: %q could split the request", k, v)
					}
				}
			}
			d := p.Describe()
			named := p.Name + " " + p.BasicUser
			for _, c := range p.Cookies {
				named += " " + c.Name
			}
			for _, h := range p.Headers {
				named += " " + h[0]
			}
			for _, secret := range []string{p.Bearer, p.BasicPass} {
				if len(secret) >= 12 && strings.Contains(d, secret) && !strings.Contains(named, secret) {
					t.Fatalf("description %q repeats a secret", d)
				}
			}
		}
	})
}
