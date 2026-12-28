//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package term

type termios struct{}

func getTermios(int) (termios, error) { return termios{}, ErrUnsupported }
func setTermios(int, *termios) error  { return ErrUnsupported }
func makeCbreak(*termios)             {}
