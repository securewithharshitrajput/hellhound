package main

import (
	"bytes"
	"strings"

	"github.com/securewithharshitrajput/hellhound/internal/discover"
	"github.com/securewithharshitrajput/hellhound/internal/engine"
	"github.com/securewithharshitrajput/hellhound/internal/tech"
)

// techMinConfidence is how sure a detection must be (0–100) before its
// words and checks are used.
const techMinConfidence = 50

// techNotFoundPath is requested once for detection: error pages name their
// server and framework (Whitelabel, Django's debug page, nginx's footer).
const techNotFoundPath = "/hellhound-not-found-check"

// techChecks runs the read-only checks of the detected stacks (GET only)
// and returns the confirmed exposures.
func (r *Runner) techChecks() []discover.SecurityFinding {
	if r.o.techRules == nil || len(r.techs) == 0 || r.ctx.Err() != nil {
		return nil
	}
	planned := r.o.techRules.Checks(r.techs, techMinConfidence)
	if len(planned) == 0 {
		return nil
	}
	reqs := make([]engine.Request, 0, len(planned))
	for _, c := range planned {
		u := tech.ResolvePath(r.o.baseURL, c.Path)
		if c.Path == techNotFoundPath && r.techNotFound.Err == nil && r.techNotFound.Status != 0 {
			u = "" // already answered during detection
		}
		reqs = append(reqs, engine.Request{Method: "GET", URL: u})
	}
	var send []engine.Request
	for _, q := range reqs {
		if q.URL != "" {
			send = append(send, q)
		}
	}
	answers := r.eng.DoAll(r.ctx, send)
	var out []discover.SecurityFinding
	k := 0
	for i, c := range planned {
		resp := r.techNotFound
		if reqs[i].URL != "" {
			if k >= len(answers) {
				break
			}
			resp = answers[k]
			k++
		}
		if resp.Err != nil {
			continue
		}
		// A catch-all page is not the exposure, whatever it contains.
		if c.Path != techNotFoundPath && c.Path != "/" && len(r.techNotFound.Body) > 0 && bytes.Equal(resp.Body, r.techNotFound.Body) {
			continue
		}
		ev, ok := c.Confirm(resp.Status, resp.Body)
		if !ok {
			continue
		}
		out = append(out, discover.SecurityFinding{
			Type:        "tech-exposure",
			Severity:    c.Severity,
			URL:         resp.Req.URL,
			Description: c.Title,
			Evidence:    strings.TrimSpace(c.Tech + ": " + ev),
		})
	}
	return out
}
