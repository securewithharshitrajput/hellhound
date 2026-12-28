package discover

import (
	"fmt"
	"strings"
	"time"

	"github.com/securewithharshitrajput/hellhound/internal/analyze"
	"github.com/securewithharshitrajput/hellhound/internal/engine"
)

// judge classifies one response: calibration first, then the operator's
// manual overrides. forced reports whether the response is kept only
// because of a MatchCodes override.
func (d *Discoverer) judge(dir, path string, resp engine.Response) (v analyze.Verdict, forced bool) {
	v, forced = d.judgeRaw(dir, path, resp)
	if forced && v.ClusterKey == 0 && resp.Err == nil {
		v.ClusterKey = analyze.ShapeKey(path, resp.Body) // a cheap verdict kept by -mc/-mr
	}
	return v, forced
}

func (d *Discoverer) judgeRaw(dir, path string, resp engine.Response) (v analyze.Verdict, forced bool) {
	v = d.cal.Classify(dir, path, resp)
	if resp.Err != nil {
		return v, false
	}
	if d.opts.FilterCodes[resp.Status] {
		v.Interesting, v.Reason = false, fmt.Sprintf("status %d hidden by -fc", resp.Status)
		v.Override = "-fc"
		return v, false
	}
	if d.opts.FilterSizes[resp.Length] {
		v.Interesting, v.Reason = false, fmt.Sprintf("size %d hidden by -fs", resp.Length)
		v.Override = "-fs"
		return v, false
	}
	if d.opts.FilterWords[resp.Words] {
		v.Interesting, v.Reason = false, fmt.Sprintf("%d words hidden by -fw", resp.Words)
		v.Override = "-fw"
		return v, false
	}
	if d.opts.FilterLines[resp.Lines] {
		v.Interesting, v.Reason = false, fmt.Sprintf("%d lines hidden by -fl", resp.Lines)
		v.Override = "-fl"
		return v, false
	}
	if d.opts.FilterRegex != nil && d.opts.FilterRegex.Match(resp.Body) {
		v.Interesting, v.Reason = false, "body hidden by -fr"
		v.Override = "-fr"
		return v, false
	}
	if d.opts.FilterTime.Matches(resp.Duration) {
		v.Interesting, v.Reason = false, fmt.Sprintf("response time %s hidden by -ft", resp.Duration.Round(time.Millisecond))
		v.Override = "-ft"
		return v, false
	}
	if !v.Interesting && resp.Err == nil && d.opts.MatchTime.Matches(resp.Duration) {
		v.Interesting, v.Reason = true, fmt.Sprintf("response took %s, matching -mt (calibration: %s)", resp.Duration.Round(time.Millisecond), v.Reason)
		v.Override = "-mt"
		return v, true
	}
	if !v.Interesting && d.opts.MatchCodes[resp.Status] {
		v.Interesting, v.Reason = true, fmt.Sprintf("status %d shown because of -mc (calibration: %s)", resp.Status, v.Reason)
		v.Override = "-mc"
		return v, true
	}
	if !v.Interesting && d.opts.MatchRegex != nil && resp.Status != 404 && d.opts.MatchRegex.Match(resp.Body) {
		v.Interesting, v.Reason = true, fmt.Sprintf("body matches -mr (calibration: %s)", v.Reason)
		v.Override = "-mr"
		return v, true
	}
	return v, false
}

// isGenericReason reports whether a verdict reason is one of the
// analyzer's generic "differs from the baseline" explanations, which
// describeHit replaces with what the response actually is.
func isGenericReason(r string) bool {
	return strings.Contains(r, "does not match any calibrated baseline") || strings.HasSuffix(r, ", not in baseline")
}

// TimeRule is a response-time comparison: ">500" (slower than 500 ms) or
// "<100" (faster than 100 ms).
type TimeRule struct {
	Greater bool
	Limit   time.Duration
}

// ParseTimeRule reads ">500" or "<100" (milliseconds). Empty gives nil.
func ParseTimeRule(s string) (*TimeRule, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if len(s) < 2 || (s[0] != '>' && s[0] != '<') {
		return nil, fmt.Errorf("want >N or <N in milliseconds, e.g. \">2000\" (got %q)", s)
	}
	var ms int
	if _, err := fmt.Sscanf(strings.TrimSpace(s[1:]), "%d", &ms); err != nil || ms < 0 {
		return nil, fmt.Errorf("want >N or <N in milliseconds, e.g. \">2000\" (got %q)", s)
	}
	return &TimeRule{Greater: s[0] == '>', Limit: time.Duration(ms) * time.Millisecond}, nil
}

// Matches reports whether d satisfies the rule (false for a nil rule).
func (t *TimeRule) Matches(d time.Duration) bool {
	if t == nil {
		return false
	}
	if t.Greater {
		return d > t.Limit
	}
	return d < t.Limit
}
