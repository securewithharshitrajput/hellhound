package cdp

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// serverConn is the server side of a test WebSocket: it reads masked
// client frames and writes unmasked frames, possibly fragmented.
type serverConn struct {
	c  net.Conn
	br *bufio.Reader
}

func (s *serverConn) write(fin bool, op byte, p []byte) {
	b := byte(op)
	if fin {
		b |= 0x80
	}
	hdr := []byte{b}
	switch n := len(p); {
	case n <= 125:
		hdr = append(hdr, byte(n))
	case n <= 0xFFFF:
		hdr = append(hdr, 126, byte(n>>8), byte(n))
	default:
		hdr = append(hdr, 127)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}
	s.c.Write(append(hdr, p...))
}

func (s *serverConn) read() (op byte, p []byte, err error) {
	var h [2]byte
	if _, err = io.ReadFull(s.br, h[:]); err != nil {
		return
	}
	if h[1]&0x80 == 0 {
		return 0, nil, errors.New("client frame not masked")
	}
	n := uint64(h[1] & 0x7F)
	if n == 126 {
		var b [2]byte
		io.ReadFull(s.br, b[:])
		n = uint64(binary.BigEndian.Uint16(b[:]))
	} else if n == 127 {
		var b [8]byte
		io.ReadFull(s.br, b[:])
		n = binary.BigEndian.Uint64(b[:])
	}
	var mask [4]byte
	io.ReadFull(s.br, mask[:])
	p = make([]byte, n)
	io.ReadFull(s.br, p)
	for i := range p {
		p[i] ^= mask[i&3]
	}
	return h[0] & 0x0F, p, nil
}

// wsServer runs handle for each WebSocket connection. badAccept sends a
// wrong Sec-WebSocket-Accept.
func wsServer(t *testing.T, badAccept bool, handle func(*serverConn)) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "websocket" || r.Header.Get("Sec-WebSocket-Version") != "13" {
			http.Error(w, "not a websocket", 400)
			return
		}
		accept := acceptKey(r.Header.Get("Sec-WebSocket-Key"))
		if badAccept {
			accept = "nope"
		}
		c, brw, _ := w.(http.Hijacker).Hijack()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n")
		brw.Flush()
		handle(&serverConn{c: c, br: brw.Reader})
		c.Close()
	}))
	t.Cleanup(srv.Close)
	return "ws://" + strings.TrimPrefix(srv.URL, "http://") + "/devtools/browser/x"
}

func TestWSFramesSizesFragmentsPing(t *testing.T) {
	big := strings.Repeat("x", 70000) // 64-bit length
	mid := strings.Repeat("y", 300)   // 16-bit length
	got := make(chan string, 4)
	url := wsServer(t, false, func(s *serverConn) {
		for i := 0; i < 3; i++ { // echo three client messages
			op, p, err := s.read()
			if err != nil || op != opText {
				got <- "bad client frame"
				return
			}
			got <- string(p)
		}
		s.write(true, opText, []byte("small"))
		s.write(true, opText, []byte(mid))
		s.write(true, opText, []byte(big))
		s.write(true, opPing, []byte("hi"))       // answered automatically
		s.write(false, opText, []byte("frag-"))   // first fragment
		s.write(true, opPing, []byte("mid-ping")) // control frame between fragments
		s.write(true, opContinuation, []byte("ment"))
		if op, p, _ := s.read(); op != opPong || string(p) != "hi" {
			got <- "no pong"
		}
		s.read() // second pong
		s.write(true, opClose, []byte{0x03, 0xE8})
		s.read()
	})
	ws, err := dialWS(context.Background(), url, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"a", mid, big} {
		if err := ws.WriteText([]byte(m)); err != nil {
			t.Fatal(err)
		}
		if g := <-got; g != m {
			t.Fatalf("server got %d bytes, want %d", len(g), len(m))
		}
	}
	for _, want := range []string{"small", mid, big, "frag-ment"} {
		m, err := ws.ReadMessage()
		if err != nil || string(m) != want {
			t.Fatalf("read %d bytes (%v), want %d", len(m), err, len(want))
		}
	}
	if _, err := ws.ReadMessage(); err != io.EOF {
		t.Errorf("after close: %v, want EOF", err)
	}
	select {
	case g := <-got:
		t.Error(g)
	default:
	}
}

func TestWSRejects(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := dialWS(ctx, "ws://example.com:9222/devtools", 0); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Errorf("a non-loopback host must be refused: %v", err)
	}
	if _, err := dialWS(ctx, "wss://127.0.0.1:9222/x", 0); err == nil {
		t.Error("wss is not supported and must be refused")
	}
	if _, err := dialWS(ctx, wsServer(t, true, func(*serverConn) {}), 0); err == nil || !strings.Contains(err.Error(), "Accept") {
		t.Errorf("a wrong accept key must fail the handshake: %v", err)
	}
	// A message over the limit is refused before it is read into memory.
	url := wsServer(t, false, func(s *serverConn) {
		s.write(true, opText, make([]byte, 5000))
		time.Sleep(100 * time.Millisecond)
	})
	ws, err := dialWS(ctx, url, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ws.ReadMessage(); !errors.Is(err, ErrMessageTooLarge) {
		t.Errorf("oversized message: %v", err)
	}
	// Masked server frames break the protocol.
	url = wsServer(t, false, func(s *serverConn) {
		s.c.Write([]byte{0x81, 0x80 | 1, 1, 2, 3, 4, 'a'})
		time.Sleep(100 * time.Millisecond)
	})
	ws, _ = dialWS(ctx, url, 0)
	if _, err := ws.ReadMessage(); err == nil || !strings.Contains(err.Error(), "masked") {
		t.Errorf("masked server frame: %v", err)
	}
}

// A fake DevTools endpoint: answers calls by id out of order, sends events
// with session ids, and returns protocol errors.
func TestConnCallsEventsErrors(t *testing.T) {
	url := wsServer(t, false, func(s *serverConn) {
		var held []message
		for {
			op, p, err := s.read()
			if err != nil || op == opClose {
				return
			}
			var m message
			json.Unmarshal(p, &m)
			switch m.Method {
			case "Slow.call":
				held = append(held, m)
			case "Fast.call":
				ev, _ := json.Marshal(message{Method: "Network.requestWillBeSent", SessionID: "S1", Params: json.RawMessage(`{"requestId":"1"}`)})
				s.write(true, opText, ev)
				r, _ := json.Marshal(message{ID: m.ID, Result: json.RawMessage(`{"value":42}`)})
				s.write(true, opText, r)
				for _, h := range held { // answer the slow one after the fast one
					r, _ := json.Marshal(message{ID: h.ID, Result: json.RawMessage(`{"value":1}`)})
					s.write(true, opText, r)
				}
			case "Bad.call":
				r, _ := json.Marshal(message{ID: m.ID, Error: &Error{Code: -32601, Message: "'Bad.call' wasn't found"}})
				s.write(true, opText, r)
			}
		}
	})
	c, err := Dial(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	events := make(chan Event, 4)
	unsub := c.Subscribe(func(e Event) { events <- e })
	slow := make(chan int, 1)
	go func() {
		var r struct{ Value int }
		c.Call(context.Background(), "", "Slow.call", nil, &r)
		slow <- r.Value
	}()
	time.Sleep(50 * time.Millisecond)
	var r struct{ Value int }
	if err := c.Call(context.Background(), "S1", "Fast.call", map[string]int{"a": 1}, &r); err != nil || r.Value != 42 {
		t.Fatalf("fast call: %v %v", r, err)
	}
	if v := <-slow; v != 1 {
		t.Errorf("slow call answered out of order got %d", v)
	}
	if e := <-events; e.Method != "Network.requestWillBeSent" || e.SessionID != "S1" {
		t.Errorf("event %+v", e)
	}
	unsub()
	err = c.Call(context.Background(), "", "Bad.call", nil, nil)
	var pe *Error
	if !errors.As(err, &pe) || pe.Code != -32601 || pe.Method != "Bad.call" {
		t.Errorf("protocol error: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := c.Call(ctx, "", "Slow.call", nil, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("an unanswered call must end with its context: %v", err)
	}
}

// A browser that stops reading must not hang a call, or Close, forever:
// the write gives up and the connection ends.
func TestWriteToAPeerThatStopsReading(t *testing.T) {
	old := writeTimeout
	writeTimeout = 300 * time.Millisecond
	defer func() { writeTimeout = old }()
	release := make(chan struct{})
	url := wsServer(t, false, func(s *serverConn) { <-release }) // never reads
	defer close(release)
	c, err := Dial(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	big := map[string]string{"x": strings.Repeat("a", 4<<20)}
	done := make(chan error, 1)
	go func() {
		for {
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			err := c.Call(ctx, "", "Runtime.evaluate", big, nil)
			cancel()
			if err != nil && !errors.Is(err, context.DeadlineExceeded) {
				done <- err
				return
			}
		}
	}()
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, ErrClosed) && !errors.Is(err, net.ErrClosed) {
			t.Logf("write ended with: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a call kept writing to a peer that never reads")
	}
	closed := make(chan struct{})
	go func() { c.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close hung on a peer that never reads")
	}
}

// Only a profile whose lock names this host and a dead process is swept.
func TestSweepStaleProfiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("not swept on Windows")
	}
	dir := t.TempDir()
	host, _ := os.Hostname()
	dead := exec.Command("true")
	if err := dead.Run(); err != nil {
		t.Skip(err)
	}
	mk := func(name, lock string, age time.Duration) string {
		p := filepath.Join(dir, name)
		os.Mkdir(p, 0o700)
		os.WriteFile(filepath.Join(p, "Local State"), []byte("{}"), 0o600)
		if lock != "" {
			os.Symlink(lock, filepath.Join(p, "SingletonLock"))
		}
		ts := time.Now().Add(-age)
		os.Chtimes(p, ts, ts)
		return p
	}
	stale := mk(profilePrefix+"1", fmt.Sprintf("%s-%d", host, dead.Process.Pid), time.Hour)
	keep := []string{
		mk(profilePrefix+"2", fmt.Sprintf("%s-%d", host, os.Getpid()), time.Hour),        // a live browser
		mk(profilePrefix+"3", fmt.Sprintf("other-host-%d", dead.Process.Pid), time.Hour), // another machine's (shared /tmp)
		mk(profilePrefix+"4", "", time.Hour),                                             // no lock: cannot judge
		mk(profilePrefix+"5", fmt.Sprintf("%s-%d", host, dead.Process.Pid), 0),           // just created
		mk("chrome-other-6", fmt.Sprintf("%s-%d", host, dead.Process.Pid), time.Hour),    // not ours
	}
	if n := sweepStaleProfiles(dir); n != 1 {
		t.Errorf("%d removed, want 1", n)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Error("the stale profile is still there")
	}
	for _, p := range keep {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s was removed", filepath.Base(p))
		}
	}
}
