// Package auth reads authentication profiles: named sets of credentials
// (cookies, a bearer token, basic auth, custom headers) kept in a file so
// an authenticated scan can be repeated, and re-read when a session token
// is renewed during a scan.
//
//	# hellhound auth profiles
//	[admin]
//	cookie = session=abc123; csrftoken=xyz   # repeatable
//	bearer = $APP_TOKEN                      # a value can come from the environment
//	header = X-Tenant: acme                  # repeatable
//	check  = /account                        # a page only a logged-in user sees
//	login  = /auth/sso                       # extra login path (expiry detection)
//
//	[reader]
//	basic  = reader:${READER_PASSWORD}
//
// Lines before the first [section] belong to the profile "default". Secret
// values are never printed: Describe names what a profile carries.
package auth

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
)

// Profile is one set of credentials.
type Profile struct {
	Name      string
	Cookies   []*http.Cookie
	Bearer    string
	BasicUser string
	BasicPass string
	Headers   [][2]string // custom headers, in file order
	// Check is a page only a logged-in user sees (path or URL): it tells a
	// working session from an expired one.
	Check string
	// LoginPaths are extra paths that mean "log in" (beyond the usual
	// /login, /signin, /sso...).
	LoginPaths []string

	path string // the file it came from (for Reload)
}

var envRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)`)

// expand replaces $VAR and ${VAR} with environment values; a missing
// variable is an error, not an empty credential.
func expand(v string, line int) (string, error) {
	var missing string
	out := envRe.ReplaceAllStringFunc(v, func(m string) string {
		name := strings.Trim(m, "${}")
		val, ok := os.LookupEnv(name)
		if !ok && missing == "" {
			missing = name
		}
		return val
	})
	if missing != "" {
		return "", fmt.Errorf("line %d: environment variable %s is not set", line, missing)
	}
	return out, nil
}

func isControl(r rune) bool { return r < 0x20 && r != '\t' || r == 0x7f }

// isToken reports whether s is a valid HTTP header name (RFC 9110 token).
func isToken(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return false
		}
	}
	return s != ""
}

// Parse reads every profile in r.
func Parse(r io.Reader) (map[string]*Profile, []string, error) {
	profiles := map[string]*Profile{}
	var order []string
	cur := ""
	get := func() *Profile {
		name := cur
		if name == "" {
			name = "default"
		}
		p := profiles[name]
		if p == nil {
			p = &Profile{Name: name}
			profiles[name] = p
			order = append(order, name)
		}
		return p
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			if !strings.HasSuffix(line, "]") || len(line) < 3 {
				return nil, nil, fmt.Errorf("line %d: a section is written [name]", n)
			}
			cur = strings.TrimSpace(line[1 : len(line)-1])
			if cur == "" || strings.ContainsAny(cur, " \t[]") {
				return nil, nil, fmt.Errorf("line %d: invalid profile name %q", n, cur)
			}
			get()
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return nil, nil, fmt.Errorf("line %d: expected key = value", n)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		if i := strings.Index(val, " #"); i >= 0 { // trailing comment
			val = strings.TrimSpace(val[:i])
		}
		val, err := expand(val, n)
		if err != nil {
			return nil, nil, err
		}
		if val == "" {
			return nil, nil, fmt.Errorf("line %d: %s has no value", n, key)
		}
		// A control character (a NUL, or a line break from an environment
		// variable) cannot go into a request header: the HTTP client would
		// refuse every request, so the scan would quietly find nothing.
		if i := strings.IndexFunc(val, isControl); i >= 0 {
			return nil, nil, fmt.Errorf("line %d: %s holds a control character (byte %#02x)", n, key, val[i])
		}
		p := get()
		switch key {
		case "cookie", "cookies":
			for _, part := range strings.Split(val, ";") {
				name, v, ok := strings.Cut(strings.TrimSpace(part), "=")
				name = strings.TrimSpace(name)
				if !ok || name == "" || strings.ContainsAny(name, " \t,") {
					if strings.TrimSpace(part) == "" {
						continue
					}
					return nil, nil, fmt.Errorf("line %d: a cookie is written name=value", n)
				}
				p.Cookies = append(p.Cookies, &http.Cookie{Name: name, Value: strings.TrimSpace(v)})
			}
		case "bearer", "token":
			p.Bearer = strings.TrimSpace(strings.TrimPrefix(val, "Bearer "))
		case "basic":
			u, pw, ok := strings.Cut(val, ":")
			if !ok || u == "" {
				return nil, nil, fmt.Errorf("line %d: basic is written user:password", n)
			}
			p.BasicUser, p.BasicPass = u, pw
		case "header":
			name, v, ok := strings.Cut(val, ":")
			name = strings.TrimSpace(name)
			if !ok || name == "" || strings.ContainsAny(name, " \t") {
				return nil, nil, fmt.Errorf("line %d: a header is written Name: value", n)
			}
			if !isToken(name) {
				return nil, nil, fmt.Errorf("line %d: %q is not a valid header name", n, name)
			}
			p.Headers = append(p.Headers, [2]string{http.CanonicalHeaderKey(name), strings.TrimSpace(v)})
		case "check":
			p.Check = val
		case "login":
			p.LoginPaths = append(p.LoginPaths, val)
		default:
			return nil, nil, fmt.Errorf("line %d: unknown key %q (cookie, bearer, basic, header, check, login)", n, key)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}
	for _, name := range order {
		if err := profiles[name].validate(); err != nil {
			return nil, nil, fmt.Errorf("profile %s: %w", name, err)
		}
	}
	return profiles, order, nil
}

func (p *Profile) validate() error {
	auths := 0
	for _, has := range []bool{p.Bearer != "", p.BasicUser != ""} {
		if has {
			auths++
		}
	}
	for _, h := range p.Headers {
		if h[0] == "Authorization" {
			auths++
		}
		if h[0] == "Cookie" && len(p.Cookies) > 0 {
			return fmt.Errorf("both cookie = and a Cookie header: use one")
		}
	}
	if auths > 1 {
		return fmt.Errorf("more than one Authorization (bearer, basic, an Authorization header): use one")
	}
	if auths == 0 && len(p.Cookies) == 0 && len(p.Headers) == 0 {
		return fmt.Errorf("no credentials (cookie, bearer, basic or header)")
	}
	return nil
}

// Load reads the profile name ("" = the only one, or "default") from path.
// It warns through warn when other users can read the file.
func Load(path, name string, warn func(string)) (*Profile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Mode().Perm()&0o077 != 0 && warn != nil {
		warn(fmt.Sprintf("%s can be read by other users of this machine (mode %v): it holds credentials — chmod 600 %s", path, st.Mode().Perm(), path))
	}
	profiles, order, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(order) == 0 {
		return nil, fmt.Errorf("%s: no profile in the file", path)
	}
	if name == "" {
		switch {
		case len(order) == 1:
			name = order[0]
		case profiles["default"] != nil:
			name = "default"
		default:
			return nil, fmt.Errorf("%s has several profiles (%s): choose one with -auth-name", path, strings.Join(order, ", "))
		}
	}
	p := profiles[name]
	if p == nil {
		return nil, fmt.Errorf("%s has no profile %q (it has %s)", path, name, strings.Join(order, ", "))
	}
	p.path = path
	return p, nil
}

// Reload reads the profile again from its file (after the user renewed a
// token in it).
func (p *Profile) Reload() (*Profile, error) {
	if p.path == "" {
		return nil, fmt.Errorf("profile %s was not read from a file", p.Name)
	}
	return Load(p.path, p.Name, nil)
}

// Path is the file the profile was read from.
func (p *Profile) Path() string { return p.path }

// Headers returns the request headers the profile adds. withCookies
// false leaves cookies out (they go into a cookie jar instead).
func (p *Profile) HeaderMap(withCookies bool) map[string]string {
	h := map[string]string{}
	for _, kv := range p.Headers {
		h[kv[0]] = kv[1]
	}
	switch {
	case p.Bearer != "":
		h["Authorization"] = "Bearer " + p.Bearer
	case p.BasicUser != "":
		h["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(p.BasicUser+":"+p.BasicPass))
	}
	if withCookies && len(p.Cookies) > 0 {
		parts := make([]string, len(p.Cookies))
		for i, c := range p.Cookies {
			parts[i] = c.Name + "=" + c.Value
		}
		h["Cookie"] = strings.Join(parts, "; ")
	}
	return h
}

// Describe says what the profile carries, without any secret value.
func (p *Profile) Describe() string {
	var parts []string
	if len(p.Cookies) > 0 {
		names := make([]string, len(p.Cookies))
		for i, c := range p.Cookies {
			names[i] = c.Name
		}
		parts = append(parts, "cookies "+strings.Join(names, ", "))
	}
	if p.Bearer != "" {
		parts = append(parts, "a bearer token")
	}
	if p.BasicUser != "" {
		parts = append(parts, "basic auth as "+p.BasicUser)
	}
	var hs []string
	for _, h := range p.Headers {
		hs = append(hs, h[0])
	}
	sort.Strings(hs)
	if len(hs) > 0 {
		parts = append(parts, "header(s) "+strings.Join(hs, ", "))
	}
	return fmt.Sprintf("profile %s: %s", p.Name, strings.Join(parts, "; "))
}

// loginRe matches the paths that mean "log in" on most sites and SSO
// providers.
var loginRe = regexp.MustCompile(`(?i)(^|/|\.)(log-?in|sign-?in|sign_in|logon|auth(enticate|orize)?|sso|saml2?|oauth2?|openid(-connect)?|cas|adfs|session/new|accounts?/login|users?/sign_in|idp|okta|login\.microsoftonline|accounts\.google)(/|$|\?|#|\.|-)`)

// IsLoginURL reports whether u (a path or URL) points at a login or SSO
// page; extra are a profile's own login paths.
func IsLoginURL(u string, extra []string) bool {
	if loginRe.MatchString(u) {
		return true
	}
	for _, e := range extra {
		if e != "" && strings.Contains(strings.ToLower(u), strings.ToLower(e)) {
			return true
		}
	}
	return false
}

// logoutRe matches links and words that end a session.
var logoutRe = regexp.MustCompile(`(?i)(^|/|_|-)(log-?out|log-?off|logoff|sign-?out|sign_out|signoff|end-?session|session/(destroy|end|delete))($|/|\?|#|\.|_|-)`)

// IsLogout reports whether a path, URL or word would end the session.
func IsLogout(s string) bool { return logoutRe.MatchString(s) }
