package main

import "testing"

func TestSentSummary(t *testing.T) {
	if got := sentSummary(12, 12); got != "sent 12 requests" {
		t.Errorf("whole run in one phase: %q", got)
	}
	if got := sentSummary(12, 273); got != "sent 12 requests, 273 in the whole run" {
		t.Errorf("one phase of a longer run: %q", got)
	}
}

func TestSlowdownSummary(t *testing.T) {
	cases := []struct {
		timeouts, limits, blocks int64
		want                     string
	}{
		{0, 0, 0, ""},
		{0, 0, 1, "slowed down 1 time(s) because the target's firewall was blocking requests; finished at 10 request(s)/sec"},
		{2, 0, 0, "slowed down 2 time(s) because the target was timing out; finished at 10 request(s)/sec"},
		{0, 3, 0, "slowed down 3 time(s) because the target answered 429 Too Many Requests; finished at 10 request(s)/sec"},
		{2, 0, 1, "slowed down 3 time(s) (2 because the target was timing out, 1 because the target's firewall was blocking requests); finished at 10 request(s)/sec"},
	}
	for _, c := range cases {
		if got := slowdownSummary(c.timeouts, c.limits, c.blocks, 10); got != c.want {
			t.Errorf("slowdownSummary(%d, %d, %d)\n got %q\nwant %q", c.timeouts, c.limits, c.blocks, got, c.want)
		}
	}
}
