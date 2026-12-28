package term

import (
	"os"
	"syscall"
	"testing"
	"unsafe"
)

// openPty opens a pseudo-terminal pair (master, slave) using only syscall.
func openPty(t *testing.T) (*os.File, *os.File) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("no /dev/ptmx: %v", err)
	}
	var unlock int32
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); e != 0 {
		t.Skipf("unlockpt: %v", e)
	}
	var n uint32
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), syscall.TIOCGPTN, uintptr(unsafe.Pointer(&n))); e != 0 {
		t.Skipf("ptsname: %v", e)
	}
	s, err := os.OpenFile("/dev/pts/"+itoa(int(n)), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("open slave: %v", err)
	}
	return m, s
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// Cbreak turns off ICANON and ECHO but keeps ISIG (Ctrl+C) and output
// processing; Restore brings back every setting, and is safe to repeat.
func TestCbreakAndRestore(t *testing.T) {
	m, s := openPty(t)
	defer m.Close()
	defer s.Close()
	if !IsTerminal(s) {
		t.Fatal("pty slave is not a terminal")
	}
	fd := int(s.Fd())
	before, err := getTermios(fd)
	if err != nil {
		t.Fatal(err)
	}
	st, err := Cbreak(fd)
	if err != nil {
		t.Fatal(err)
	}
	during, _ := getTermios(fd)
	if during.Lflag&(syscall.ICANON|syscall.ECHO) != 0 {
		t.Errorf("ICANON/ECHO still on: %#x", during.Lflag)
	}
	if during.Lflag&syscall.ISIG == 0 || during.Oflag != before.Oflag {
		t.Error("cbreak must keep signals and output processing")
	}
	if err := st.Restore(); err != nil {
		t.Fatal(err)
	}
	after, _ := getTermios(fd)
	if after != before {
		t.Errorf("not restored:\n before %+v\n after  %+v", before, after)
	}
	if err := st.Restore(); err != nil {
		t.Errorf("second Restore: %v", err)
	}
	// Bytes arrive one at a time, without waiting for Enter.
	st2, _ := Cbreak(fd)
	defer st2.Restore()
	m.Write([]byte("p"))
	buf := make([]byte, 4)
	if n, err := s.Read(buf); err != nil || string(buf[:n]) != "p" {
		t.Errorf("read %q, %v", buf[:n], err)
	}
}

func TestNotATerminal(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "x")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if IsTerminal(f) {
		t.Error("a regular file is not a terminal")
	}
	if _, err := Cbreak(int(f.Fd())); err == nil {
		t.Error("Cbreak on a regular file should fail")
	}
}
