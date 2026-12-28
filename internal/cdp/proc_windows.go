//go:build windows

package cdp

import "os/exec"

func isolate(cmd *exec.Cmd) {}

func killTree(cmd *exec.Cmd) {
	if cmd.Process != nil {
		cmd.Process.Kill()
	}
}

// processGone: stale profiles are not swept on Windows (Chrome's lock there
// is a file held open, not a link naming the owner).
func processGone(pid int) bool { return false }
