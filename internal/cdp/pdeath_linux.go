package cdp

import (
	"os/exec"
	"runtime"
	"syscall"
)

// startGuarded starts cmd so that the kernel kills it if hellhound dies,
// even by SIGKILL (PR_SET_PDEATHSIG). The signal follows the OS thread
// that started the child, not the process, so the start happens on a
// thread locked for the browser's whole lifetime; release ends it.
func startGuarded(cmd *exec.Cmd) (release func(), err error) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Pdeathsig = syscall.SIGKILL
	started := make(chan error, 1)
	stop := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		err := cmd.Start()
		started <- err
		if err != nil {
			runtime.UnlockOSThread()
			return
		}
		<-stop
		// Returning while locked ends this thread; the browser has already
		// been stopped by then.
	}()
	if err := <-started; err != nil {
		return func() {}, err
	}
	var closed bool
	return func() {
		if !closed {
			closed = true
			close(stop)
		}
	}, nil
}
