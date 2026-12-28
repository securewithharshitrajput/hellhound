package discover

import (
	"testing"

	"github.com/securewithharshitrajput/hellhound/internal/analyze"
	"github.com/securewithharshitrajput/hellhound/internal/engine"
)

// An operator override is recorded without losing calibration's own stage.
func TestJudgeRecordsOverride(t *testing.T) {
	d := New(nil, Options{BaseURL: "http://t", FilterCodes: map[int]bool{200: true}, MatchCodes: map[int]bool{404: true}})
	v, _ := d.judge("/", "/x", engine.Response{Status: 200, Body: []byte("hello")})
	if v.Interesting || v.Override != "-fc" || v.Stage != analyze.StageUncalibrated {
		t.Errorf("-fc: %+v", v)
	}
	v, forced := d.judge("/", "/x", engine.Response{Status: 404})
	if !forced || v.Override != "-mc" || v.Stage != analyze.StageNotFoundStatus {
		t.Errorf("-mc: %+v forced=%v", v, forced)
	}
}
