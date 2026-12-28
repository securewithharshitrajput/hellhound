package main

import (
	"fmt"
	"io"
	"os"
)

// Console owns stderr while hellhound runs: the log and the live progress
// line. Every message on stderr goes through it, so the progress line is
// always cleared before a log line is written, and the interactive console
// can take over the terminal by supplying another implementation.
type Console interface {
	Printf(format string, a ...any)           // like fmt.Fprintf to stderr
	Println(a ...any)                         // like fmt.Fprintln to stderr
	Line(format string, a ...any)             // one log line; the newline is added
	Update(dir string, done, total, hits int) // a classified response (progress line)
	DirDone(hits int)                         // a directory finished
	Clear()                                   // remove the progress line
	StartProgress(on bool, sent func() int64) // begin drawing the progress line
	Hold(on bool)                             // keep the log back (interactive inspector) / write it
	Direct(s string)                          // the interactive console's own output, even while held
}

// termConsole writes the log to w (coloured, filtered for -silent, or plain)
// and draws the progress line on it when it is a terminal.
type termConsole struct{ prog *progress }

func newConsole(w io.Writer) *termConsole {
	return &termConsole{prog: &progress{w: w, width: 110}}
}

func (c *termConsole) Printf(format string, a ...any) { c.prog.raw(fmt.Sprintf(format, a...)) }
func (c *termConsole) Println(a ...any)               { c.prog.raw(fmt.Sprintln(a...)) }
func (c *termConsole) Line(format string, a ...any)   { c.prog.Println(format, a...) }
func (c *termConsole) Update(dir string, done, total, hits int) {
	c.prog.Update(dir, done, total, hits)
}
func (c *termConsole) DirDone(hits int) { c.prog.DirDone(hits) }
func (c *termConsole) Clear()           { c.prog.Clear() }
func (c *termConsole) Hold(on bool)     { c.prog.hold(on) }
func (c *termConsole) Direct(s string)  { c.prog.direct(s) }

// StartProgress turns the live line on (only meaningful on a terminal) and
// gives it the request counter it reports.
func (c *termConsole) StartProgress(on bool, sent func() int64) {
	p := newProgress(os.Stderr, on, sent)
	p.w = c.prog.w
	c.prog = p
}

// ui is the process's console; main replaces it once output settings are
// known (colour, -silent).
var ui Console = newConsole(os.Stderr)
