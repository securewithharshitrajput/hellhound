package report

import (
	"encoding/csv"
	"encoding/json"
	"hash/fnv"
	"io"
	"sort"
	"strconv"
	"strings"
)

// WriteCSV writes one row per FINDING (flattening clusters — every member,
// not just representatives), so the output feeds cleanly into spreadsheets,
// grep/awk pipelines, or a database import. Header row first. Security
// findings follow with kind="security" (severity in its column), then the
// detected technologies with kind="technology" (version in the reason
// column, confidence in its own).
func WriteCSV(w io.Writer, r JSONReport) error {
	cw := csv.NewWriter(w)
	defer cw.Flush()
	if err := cw.Write([]string{"kind", "type", "severity", "url", "status", "length", "words", "lines", "depth", "reason", "evidence", "confidence", "stage", "cluster", "cluster_size"}); err != nil {
		return err
	}
	writeRow := func(f JSONFinding, cluster, size int) error {
		return cw.Write([]string{
			"endpoint", "", "",
			csvCell(f.URL),
			strconv.Itoa(f.Status),
			strconv.Itoa(f.Length),
			strconv.Itoa(f.Words),
			strconv.Itoa(f.Lines),
			strconv.Itoa(f.Depth),
			csvCell(f.Reason), "",
			f.Confidence, string(f.Stage), strconv.Itoa(cluster), strconv.Itoa(size),
		})
	}
	for i, c := range r.Clusters {
		members := c.Members
		if len(members) == 0 {
			members = []JSONFinding{c.Representative}
		}
		for _, m := range members {
			if err := writeRow(m, i+1, c.MemberCount); err != nil {
				return err
			}
		}
	}
	for _, s := range CleanFindings(r.SecurityFindings) {
		if err := cw.Write([]string{
			"security", s.Type, s.Severity,
			csvCell(s.URL), "", "", "", "", "",
			csvCell(s.Description), csvCell(s.Evidence), "", "", "", "",
		}); err != nil {
			return err
		}
	}
	for _, t := range r.Technologies {
		if err := cw.Write([]string{
			"technology", csvCell(t.Name), "",
			"", "", "", "", "", "",
			csvCell(t.Version), csvCell(strings.Join(t.Evidence, "; ")), strconv.Itoa(t.Confidence), "", "", "",
		}); err != nil {
			return err
		}
	}
	return cw.Error()
}

// --- SARIF 2.1.0 ---
//
// SARIF (Static Analysis Results Interchange Format) is what CI systems —
// GitHub code scanning in particular — ingest to display findings in a PR /
// security dashboard. Every finding type gets its own rule (with GitHub's
// "security-severity" so the dashboard ranks it), every result names its
// rule by id and index, identical results are written once, and each
// result carries a stable fingerprint so the same exposure is recognised
// across runs.

type sarifReport struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool      `json:"tool"`
	Results    []sarifResult  `json:"results"`
	Properties map[string]any `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     sarifText      `json:"shortDescription"`
	HelpURI              string         `json:"helpUri,omitempty"`
	DefaultConfiguration *sarifConfig   `json:"defaultConfiguration,omitempty"`
	Properties           map[string]any `json:"properties,omitempty"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

const sarifRuleEndpoint = "hellhound/discovered-endpoint"

// SARIFVersion is the tool version written into SARIF reports (set by the
// command from its version).
var SARIFVersion = ""

// sarifRuleText describes each finding type.
var sarifRuleText = map[string]string{
	"sensitive-file":     "A sensitive file (secrets, source control, backup, dump) is publicly reachable",
	"dir-listing":        "Directory listing is enabled: every file in the directory can be enumerated",
	"dangerous-methods":  "The server accepts PUT, DELETE, PATCH or TRACE on an endpoint",
	"open-redirect":      "A URL parameter is sent back in the Location header without validation",
	"info-disclosure":    "A response header exposes framework or runtime version information",
	"source-map":         "A JavaScript source map is public: it exposes the original source files",
	"tech-exposure":      "A stack-specific debug, admin or status endpoint is public",
	"insecure-form":      "A form sends credentials over plain HTTP",
	"exposed-copy":       "A copy of the site (backup or old version) is reachable",
	"clickjacking":       "The page can be framed by any site (no X-Frame-Options or frame-ancestors)",
	"missing-csp":        "No Content-Security-Policy",
	"missing-nosniff":    "No X-Content-Type-Options: nosniff",
	"missing-hsts":       "No Strict-Transport-Security on an HTTPS site",
	"cors":               "Cross-origin resource sharing is too permissive",
	"cookie-flags":       "A session cookie lacks Secure, HttpOnly or SameSite",
	"permissions-policy": "The Permissions-Policy header is missing or too broad",
	"login-form":         "A login form was found",
	"upload-form":        "A file upload form was found",
}

// sarifLevelFor maps hellhound severities to SARIF levels (none, note,
// warning, error).
func sarifLevelFor(severity string) string {
	switch severity {
	case "high":
		return "error"
	case "medium", "low":
		return "warning"
	}
	return "note"
}

// securitySeverity is GitHub's 0.0–10.0 score per severity (critical is
// 9.0+, high 7.0–8.9, medium 4.0–6.9, low 0.1–3.9).
func securitySeverity(severity string) float64 {
	switch severity {
	case "high":
		return 8.0
	case "medium":
		return 5.5
	case "low":
		return 3.0
	}
	return 0.0
}

var sevRank = map[string]int{"high": 3, "medium": 2, "low": 1, "info": 0}

func ruleName(t string) string {
	var b strings.Builder
	for _, part := range strings.FieldsFunc(t, func(r rune) bool { return r == '-' || r == '_' || r == ' ' }) {
		b.WriteString(strings.ToUpper(part[:1]) + part[1:])
	}
	return b.String()
}

func fingerprint(parts ...string) string {
	h := fnv.New64a()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return strconv.FormatUint(h.Sum64(), 16)
}

// WriteSARIF writes the findings as a SARIF 2.1.0 document.
func WriteSARIF(w io.Writer, r JSONReport) error {
	findings := CleanFindings(r.SecurityFindings)
	rules := []sarifRule{{
		ID: sarifRuleEndpoint, Name: "DiscoveredEndpoint",
		ShortDescription:     sarifText{Text: "An endpoint discovered by calibrated content discovery or crawling"},
		HelpURI:              "https://github.com/securewithharshitrajput/hellhound#reading-the-output",
		DefaultConfiguration: &sarifConfig{Level: "note"},
		Properties:           map[string]any{"tags": []string{"recon"}, "precision": "high"},
	}}
	ruleIndex := map[string]int{sarifRuleEndpoint: 0}
	worst := map[string]string{}
	for _, f := range findings {
		if cur, ok := worst[f.Type]; !ok || sevRank[f.Severity] > sevRank[cur] {
			worst[f.Type] = f.Severity
		}
	}
	types := make([]string, 0, len(worst))
	for t := range worst {
		types = append(types, t)
	}
	sort.Strings(types)
	for _, t := range types {
		desc := sarifRuleText[t]
		if desc == "" {
			desc = "hellhound " + t + " finding"
		}
		id := "hellhound/" + t
		ruleIndex[id] = len(rules)
		rules = append(rules, sarifRule{
			ID: id, Name: ruleName(t),
			ShortDescription:     sarifText{Text: desc},
			HelpURI:              "https://github.com/securewithharshitrajput/hellhound#tier-a-security-findings",
			DefaultConfiguration: &sarifConfig{Level: sarifLevelFor(worst[t])},
			Properties: map[string]any{
				"tags":              []string{"security"},
				"security-severity": strconv.FormatFloat(securitySeverity(worst[t]), 'f', 1, 64),
			},
		})
	}

	run := sarifRun{
		Tool: sarifTool{Driver: sarifDriver{
			Name: "hellhound", Version: SARIFVersion,
			InformationURI: "https://github.com/securewithharshitrajput/hellhound",
			Rules:          rules,
		}},
		Results: []sarifResult{},
	}
	seen := map[string]bool{}
	add := func(res sarifResult) {
		key := res.RuleID + "\x00" + res.Locations[0].PhysicalLocation.ArtifactLocation.URI + "\x00" + res.Message.Text
		if seen[key] {
			return
		}
		seen[key] = true
		res.RuleIndex = ruleIndex[res.RuleID]
		run.Results = append(run.Results, res)
	}
	loc := func(uri string) []sarifLocation {
		return []sarifLocation{{PhysicalLocation: sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: uri}}}}
	}
	for _, c := range r.Clusters {
		members := c.Members
		if len(members) == 0 {
			members = []JSONFinding{c.Representative}
		}
		for _, f := range members {
			props := map[string]any{"status": f.Status, "length": f.Length, "cluster_size": c.MemberCount}
			if f.Confidence != "" {
				props["confidence"] = f.Confidence
			}
			if f.Stage != "" {
				props["stage"] = string(f.Stage)
			}
			add(sarifResult{
				RuleID: sarifRuleEndpoint, Level: "note",
				Message:             sarifText{Text: "[" + strconv.Itoa(f.Status) + "] " + f.URL + " — " + f.Reason},
				Locations:           loc(f.URL),
				PartialFingerprints: map[string]string{"hellhound/v1": fingerprint(sarifRuleEndpoint, f.URL, strconv.Itoa(f.Status))},
				Properties:          props,
			})
		}
	}
	for _, s := range findings {
		msg := "[" + strings.ToUpper(s.Severity) + "] " + s.URL + " — " + s.Description
		if s.Evidence != "" {
			msg += " (evidence: " + s.Evidence + ")"
		}
		id := "hellhound/" + s.Type
		add(sarifResult{
			RuleID: id, Level: sarifLevelFor(s.Severity),
			Message:             sarifText{Text: msg},
			Locations:           loc(s.URL),
			PartialFingerprints: map[string]string{"hellhound/v1": fingerprint(id, s.URL, s.Description)},
			Properties:          map[string]any{"severity": s.Severity},
		})
	}
	props := map[string]any{"target": r.Target}
	if len(r.Technologies) > 0 {
		var ts []map[string]any
		for _, t := range r.Technologies {
			m := map[string]any{"name": t.Name, "confidence": t.Confidence}
			if t.Version != "" {
				m["version"] = t.Version
			}
			ts = append(ts, m)
		}
		props["technologies"] = ts
	}
	run.Properties = props

	doc := sarifReport{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{run},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
