//go:build !linux

package cdp

import "os/exec"

func startGuarded(cmd *exec.Cmd) (func(), error) {
	return func() {}, cmd.Start()
}
