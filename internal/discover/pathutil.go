package discover

import (
	"strings"
)

const resultBodyPreviewCap = 8 * 1024

// capturedHeaders is the fixed set hellhound stores on each Result for
// downstream info-disclosure classification. Everything outside this set
// stays off the Result to keep per-Result memory small.
var capturedHeaders = []string{
	"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version",
	"X-Generator", "X-Runtime", "X-Rails-Version", "X-Drupal-Cache",
	"X-Drupal-Dynamic-Cache", "X-Application-Context", "X-Backend-Server",
	"X-Served-By", "X-Varnish", "Via",
}

// pathOnly strips scheme, host, query and fragment from a Location value.
func pathOnly(loc string) string {
	if i := strings.Index(loc, "://"); i >= 0 {
		loc = loc[i+3:]
		if j := strings.Index(loc, "/"); j >= 0 {
			loc = loc[j:]
		} else {
			loc = "/"
		}
	}
	if i := strings.IndexAny(loc, "?#"); i >= 0 {
		loc = loc[:i]
	}
	return loc
}

func normalizeDir(p string) string {
	p = strings.TrimRight(p, "/")
	if p == "" {
		return "/"
	}
	return p
}

func joinDir(base, seg string) string {
	if base == "/" {
		return "/" + seg
	}
	return base + "/" + seg
}

func urlPath(fullURL string) string {
	// Strip scheme://host, keep only the path portion.
	if i := strings.Index(fullURL, "://"); i >= 0 {
		rest := fullURL[i+3:]
		if j := strings.Index(rest, "/"); j >= 0 {
			return rest[j:]
		}
		return "/"
	}
	return fullURL
}

func lastSeg(p string) string {
	p = strings.TrimRight(p, "/")
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

func dedupe(ss []string) []string {
	seen := make(map[string]bool, len(ss))
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// previewOf returns up to resultBodyPreviewCap bytes of body, but ONLY for
// text/html responses — dir-listing detection needs HTML, and binary bodies
// (images, PDFs, octet-streams) just waste memory. Returns nil otherwise.
func previewOf(body []byte, contentType string) []byte {
	if len(body) == 0 {
		return nil
	}
	ct := strings.ToLower(contentType)
	if !strings.Contains(ct, "text/html") && !strings.Contains(ct, "text/plain") {
		return nil
	}
	n := len(body)
	if n > resultBodyPreviewCap {
		n = resultBodyPreviewCap
	}
	cp := make([]byte, n)
	copy(cp, body[:n])
	return cp
}

// captureHeaders stores only the headers hellhound classifies as potentially
// information-disclosing — a per-Result full-header map would waste memory
// at scan scale (thousands of Results).
func captureHeaders(h map[string][]string) map[string]string {
	if len(h) == 0 {
		return nil
	}
	var out map[string]string
	for _, name := range capturedHeaders {
		// http.Header is case-insensitive via its API; our storage is a flat
		// map[string][]string, so match case-insensitively ourselves.
		for storedName, vs := range h {
			if !strings.EqualFold(storedName, name) {
				continue
			}
			if len(vs) == 0 || vs[0] == "" {
				continue
			}
			if out == nil {
				out = map[string]string{}
			}
			out[name] = vs[0]
			break
		}
	}
	return out
}

// encodePath makes a candidate path safe to put in a request URL without
// changing what the wordlist author meant. '/' and an existing query string
// are kept, valid %XX escapes are kept (wordlists ship pre-encoded
// entries), and everything a URL cannot carry literally — spaces, '#'
// (which would silently truncate the path into a fragment), control and
// non-ASCII bytes, a stray '%' — is percent-encoded.
func encodePath(p string) string {
	const hex = "0123456789ABCDEF"
	isHex := func(c byte) bool {
		return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
	}
	var b strings.Builder
	b.Grow(len(p) + 8)
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c == '%' && i+2 < len(p) && isHex(p[i+1]) && isHex(p[i+2]):
			b.WriteByte(c)
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			strings.IndexByte("-._~/?=&!$'()*+,;:@", c) >= 0:
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		}
	}
	return b.String()
}
