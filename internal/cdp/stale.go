package cdp

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const profilePrefix = "hellhound-cdp-"

// sweepStaleProfiles removes the profiles of browsers that are gone but
// were never cleaned up — what a hellhound killed with SIGKILL, or a crash,
// leaves behind (about 2 MB each). It uses the browser's own rule for a
// stale profile: the SingletonLock link names this host and a process that
// no longer exists. A profile in use, by this or another hellhound, names a
// live browser and is kept; so is anything this rule cannot judge.
func sweepStaleProfiles(dir string) (removed int) {
	host, err := os.Hostname()
	if err != nil {
		return 0
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), profilePrefix) {
			continue
		}
		p := filepath.Join(dir, e.Name())
		if info, err := e.Info(); err != nil || time.Since(info.ModTime()) < time.Minute {
			continue // just created: its browser may not have taken the lock yet
		}
		target, err := os.Readlink(filepath.Join(p, "SingletonLock"))
		if err != nil {
			continue
		}
		i := strings.LastIndexByte(target, '-')
		if i < 0 || target[:i] != host {
			continue
		}
		pid, err := strconv.Atoi(target[i+1:])
		if err != nil || !processGone(pid) {
			continue
		}
		if os.RemoveAll(p) == nil {
			removed++
		}
	}
	return removed
}
