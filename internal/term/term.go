// Package term switches a terminal into "cbreak" mode for the interactive
// console — keys arrive one at a time and are not echoed, while Ctrl+C
// still raises SIGINT and output is processed as usual — and puts it back
// exactly as it was. Only the standard library's syscall package is used.
package term

import (
	"errors"
	"os"
	"sync"
)

// ErrUnsupported is returned where cbreak mode is not implemented.
var ErrUnsupported = errors.New("term: not supported on this platform")

// IsTerminal reports whether f is a terminal (a character device).
func IsTerminal(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// State is a terminal's saved settings.
type State struct {
	fd   int
	old  termios
	once sync.Once
	err  error
}

// Cbreak turns off line buffering and echo on fd and returns the state to
// restore. Signals (Ctrl+C, Ctrl+Z) keep working.
func Cbreak(fd int) (*State, error) {
	old, err := getTermios(fd)
	if err != nil {
		return nil, err
	}
	raw := old
	makeCbreak(&raw)
	if err := setTermios(fd, &raw); err != nil {
		return nil, err
	}
	return &State{fd: fd, old: old}, nil
}

// Restore puts the terminal back as it was before Cbreak. Calling it more
// than once is harmless; only the first call does anything.
func (s *State) Restore() error {
	if s == nil {
		return nil
	}
	s.once.Do(func() { s.err = setTermios(s.fd, &s.old) })
	return s.err
}
