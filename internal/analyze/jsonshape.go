package analyze

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// JSON "not found" answers are compared by structure, not text. An API's
// miss is usually a small object such as
//
//	{"error":"user 123 not found","request_id":"9f3a…","ts":"2026-…"}
//
// whose request id and timestamp change on every request, so neither shape
// hashing nor word overlap can recognise it reliably. Its structure can:
// the same keys every time, and some of them (here "error", once the echoed
// value is redacted) always with the same value. A real hit has other keys,
// or the same keys with a different fixed value ({"found":true} against
// {"found":false}).

// jsonModel describes one group of not-found probes that share a status
// and a key structure.
type jsonModel struct {
	status   int
	skeleton string            // the key structure, as flattenJSON writes it
	fixed    map[string]string // key path -> value identical in every probe
}

// maxJSONBody bounds the bodies parsed for structure.
const maxJSONBody = 256 * 1024

// flattenJSON parses body and returns its structure (sorted key paths with
// value types) and its scalar values by key path. ok is false when body is
// not a JSON object or array. Array elements share one path ("items[]"),
// so a list of any length has the same structure.
func flattenJSON(body []byte) (skeleton string, values map[string]string, ok bool) {
	t := bytes.TrimSpace(body)
	if len(t) == 0 || len(t) > maxJSONBody || (t[0] != '{' && t[0] != '[') {
		return "", nil, false
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(t))
	dec.UseNumber()
	if dec.Decode(&v) != nil {
		return "", nil, false
	}
	values = map[string]string{}
	paths := map[string]bool{}
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		switch x := v.(type) {
		case map[string]any:
			paths[prefix+"{}"] = true
			for k, c := range x {
				walk(prefix+"."+k, c)
			}
		case []any:
			paths[prefix+"[]"] = true
			for _, c := range x {
				walk(prefix+"[]", c)
			}
		default:
			paths[prefix+":"+fmt.Sprintf("%T", x)] = true
			if _, seen := values[prefix]; seen {
				values[prefix] = values[prefix] + "\x00" + fmt.Sprint(x)
			} else {
				values[prefix] = fmt.Sprint(x)
			}
		}
	}
	walk("$", v)
	keys := make([]string, 0, len(paths))
	for p := range paths {
		keys = append(keys, p)
	}
	sort.Strings(keys)
	return strings.Join(keys, ","), values, true
}

// redactValue removes an echoed word from a JSON value.
func redactValue(v string, words ...string) string {
	for _, w := range words {
		if w == "" {
			continue
		}
		if v == w {
			return "~"
		}
		v = strings.ReplaceAll(v, w, "~")
	}
	return v
}

// buildJSONModels groups the JSON probes by status and structure and keeps,
// for each group seen at least twice, the values that never changed.
func buildJSONModels(baseDir string, probes []Probe) map[string]*jsonModel {
	type acc struct {
		n      int
		values map[string]string
		varies map[string]bool
	}
	groups := map[string]*acc{}
	for _, p := range probes {
		if p.Resp.Err != nil {
			continue
		}
		sk, vals, ok := flattenJSON(p.Resp.Body)
		if !ok {
			continue
		}
		probePath := joinDir(baseDir, p.Token)
		key := fmt.Sprintf("%d|%s", p.Resp.Status, sk)
		g := groups[key]
		if g == nil {
			g = &acc{values: map[string]string{}, varies: map[string]bool{}}
			groups[key] = g
		}
		g.n++
		for path, v := range vals {
			v = redactValue(v, probePath, p.Token)
			if old, seen := g.values[path]; !seen {
				g.values[path] = v
			} else if old != v {
				g.varies[path] = true
			}
		}
	}
	models := map[string]*jsonModel{}
	for key, g := range groups {
		if g.n < 2 {
			continue // one sample cannot tell fixed values from changing ones
		}
		var status int
		sk := key
		if i := strings.IndexByte(key, '|'); i >= 0 {
			fmt.Sscanf(key[:i], "%d", &status)
			sk = key[i+1:]
		}
		m := &jsonModel{status: status, skeleton: sk, fixed: map[string]string{}}
		for path, v := range g.values {
			if !g.varies[path] {
				m.fixed[path] = v
			}
		}
		models[key] = m
	}
	return models
}

// matchesJSONMiss reports whether body has the structure of a learned
// not-found answer with the same fixed values. The candidate's word is
// redacted from both sides, so a word that happens to appear in a fixed
// value (the word "user" against "user not found") cancels out.
func (b *Baseline) matchesJSONMiss(status int, body []byte, echoed, seg string) (bool, int) {
	if len(b.jsonModels) == 0 {
		return false, 0
	}
	sk, vals, ok := flattenJSON(body)
	if !ok {
		return false, 0
	}
	m := b.jsonModels[fmt.Sprintf("%d|%s", status, sk)]
	if m == nil {
		return false, 0
	}
	for path, want := range m.fixed {
		if redactValue(vals[path], echoed, seg) != redactValue(want, echoed, seg) {
			return false, 0
		}
	}
	return true, len(m.fixed)
}

// jsonDiff describes how a JSON finding's keys differ from the closest
// learned not-found JSON answer of the same status: "+id +name -error". It
// is "" when the body is not JSON or no JSON not-found answer was learned.
func (b *Baseline) jsonDiff(status int, body []byte) string {
	if len(b.jsonModels) == 0 {
		return ""
	}
	sk, _, ok := flattenJSON(body)
	if !ok {
		return ""
	}
	cand := skeletonKeys(sk)
	best, bestN := "", -1
	for _, m := range b.jsonModels {
		if m.status != status {
			continue
		}
		base := skeletonKeys(m.skeleton)
		var parts []string
		for _, k := range sortedKeys(cand) {
			if !base[k] {
				parts = append(parts, "+"+k)
			}
		}
		for _, k := range sortedKeys(base) {
			if !cand[k] {
				parts = append(parts, "-"+k)
			}
		}
		if bestN < 0 || len(parts) < bestN {
			bestN = len(parts)
			if len(parts) > 8 {
				parts = append(parts[:8], fmt.Sprintf("(+%d more)", len(parts)-8))
			}
			best = strings.Join(parts, " ")
		}
	}
	if bestN == 0 {
		return "same keys as the not-found answer, different fixed values"
	}
	return best
}

// skeletonKeys turns flattenJSON's structure into readable leaf keys:
// "$.user.name:string" becomes "user.name"; containers are left out.
func skeletonKeys(sk string) map[string]bool {
	out := map[string]bool{}
	for _, p := range strings.Split(sk, ",") {
		if p == "" || strings.HasSuffix(p, "{}") || strings.HasSuffix(p, "[]") {
			continue
		}
		if i := strings.LastIndexByte(p, ':'); i >= 0 {
			p = p[:i]
		}
		p = strings.TrimPrefix(strings.TrimPrefix(p, "$"), ".")
		if p != "" {
			out[p] = true
		}
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
