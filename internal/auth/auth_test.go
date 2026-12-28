package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sample = `# profiles
cookie = sid=top-level  # belongs to "default"

[admin]
cookie = session=abc123; csrftoken=xyz
header = X-Tenant: acme
bearer = $HH_TEST_TOKEN
check  = /account
login  = /corp/portal

[reader]
basic = reader:${HH_TEST_PW}
`

func TestParseProfiles(t *testing.T) {
	t.Setenv("HH_TEST_TOKEN", "tok-1")
	t.Setenv("HH_TEST_PW", "p:w")
	ps, order, err := Parse(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(order, ",") != "default,admin,reader" {
		t.Errorf("order %v", order)
	}
	a := ps["admin"]
	h := a.HeaderMap(true)
	if h["Authorization"] != "Bearer tok-1" || h["Cookie"] != "session=abc123; csrftoken=xyz" || h["X-Tenant"] != "acme" {
		t.Errorf("admin headers %v", h)
	}
	if _, ok := a.HeaderMap(false)["Cookie"]; ok {
		t.Error("withCookies=false must leave the Cookie header out")
	}
	if a.Check != "/account" || len(a.LoginPaths) != 1 {
		t.Errorf("check/login: %+v", a)
	}
	if got := ps["reader"].HeaderMap(true)["Authorization"]; got != "Basic cmVhZGVyOnA6dw==" { // reader:p:w
		t.Errorf("basic: %q", got)
	}
	d := a.Describe()
	if strings.Contains(d, "abc123") || strings.Contains(d, "tok-1") || !strings.Contains(d, "cookies session, csrftoken") || !strings.Contains(d, "a bearer token") {
		t.Errorf("Describe must name, never show, credentials: %s", d)
	}
	if strings.Contains(ps["reader"].Describe(), "p:w") {
		t.Error("the password leaked into Describe")
	}
}

func TestParseErrors(t *testing.T) {
	os.Unsetenv("HH_NOT_SET_XYZ")
	for in, want := range map[string]string{
		"[a]\nbearer = $HH_NOT_SET_XYZ":           "HH_NOT_SET_XYZ is not set",
		"[a]\nbearer = x\nbasic = u:p":            "more than one Authorization",
		"[a]\ncookie = a=1\nheader = Cookie: b=2": "both cookie",
		"[a]\ncheck = /x":                         "no credentials",
		"[a]\nfoo = bar":                          "unknown key",
		"[a]\nheader = NoColon":                   "Name: value",
		"[a]\nbasic = nocolon":                    "user:password",
		"[a b]\nbearer = x":                       "invalid profile name",
		"bearer x":                                "key = value",
	} {
		if _, _, err := Parse(strings.NewReader(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %q", in, err, want)
		}
	}
}

func TestLoadChoosesAndReloads(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "auth.conf")
	os.WriteFile(p, []byte("[a]\nbearer = one\n[b]\nbearer = two\n"), 0o644)
	var warned string
	if _, err := Load(p, "", func(s string) { warned = s }); err == nil || !strings.Contains(err.Error(), "-auth-name") {
		t.Errorf("several profiles and no name: %v", err)
	}
	if !strings.Contains(warned, "chmod 600") {
		t.Errorf("a world-readable credentials file must be warned about: %q", warned)
	}
	if _, err := Load(p, "zzz", nil); err == nil || !strings.Contains(err.Error(), "has no profile") {
		t.Errorf("unknown name: %v", err)
	}
	b, err := Load(p, "b", nil)
	if err != nil || b.Bearer != "two" {
		t.Fatalf("load b: %v %+v", err, b)
	}
	os.WriteFile(p, []byte("[a]\nbearer = one\n[b]\nbearer = renewed\n"), 0o600)
	nb, err := b.Reload()
	if err != nil || nb.Bearer != "renewed" {
		t.Errorf("reload: %v %+v", err, nb)
	}
	os.WriteFile(p, []byte("bearer = only\n"), 0o600)
	if d, err := Load(p, "", nil); err != nil || d.Name != "default" {
		t.Errorf("single profile: %v %+v", err, d)
	}
}

func TestLoginAndLogoutPatterns(t *testing.T) {
	for _, u := range []string{"/login", "/login?next=/admin", "https://t/users/sign_in", "/auth/realms/x/protocol/openid-connect/auth",
		"https://login.microsoftonline.com/common/oauth2/authorize", "/sso/start", "/saml2/acs", "/Account/Login", "/signin-oidc"} {
		if !IsLoginURL(u, nil) {
			t.Errorf("%s is a login URL", u)
		}
	}
	for _, u := range []string{"/catalog", "/blog/logging-best-practices", "/author/jane", "/casual"} {
		if IsLoginURL(u, nil) {
			t.Errorf("%s is not a login URL", u)
		}
	}
	if !IsLoginURL("/corp/portal/start", []string{"/corp/portal"}) {
		t.Error("profile login paths")
	}
	for _, s := range []string{"logout", "/account/logout", "sign-out", "/api/session/destroy", "logoff.php", "/users/sign_out"} {
		if !IsLogout(s) {
			t.Errorf("%s ends a session", s)
		}
	}
	for _, s := range []string{"catalog", "/blog/outlook", "signup", "logos"} {
		if IsLogout(s) {
			t.Errorf("%s does not end a session", s)
		}
	}
}

// A value no request header can carry is refused when the file is read,
// with its line, instead of failing every request of the scan.
func TestParseRejectsUnsendableValues(t *testing.T) {
	t.Setenv("HH_TOKEN_WITH_NEWLINE", "abc\nX-Injected: 1")
	for _, tc := range []struct{ in, want string }{
		{"cookie = sid=a\x00b\n", "line 1: cookie holds a control character"},
		{"\nbearer = $HH_TOKEN_WITH_NEWLINE\n", "line 2: bearer holds a control character"},
		{"header = X-A: b\rc\n", "control character"},
		{"header = X(A): b\n", "not a valid header name"},
		{"header = Ünicode: b\n", "not a valid header name"},
	} {
		_, _, err := Parse(strings.NewReader(tc.in))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: err %v, want %q", tc.in, err, tc.want)
		}
	}
	if _, _, err := Parse(strings.NewReader("header = X-Tab: a\tb\ncookie = a=b c\n")); err != nil {
		t.Errorf("a tab or a space inside a value is fine: %v", err)
	}
}
