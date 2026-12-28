package cdp

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net"
	"testing"
	"time"
)

// discardConn is a net.Conn whose writes (pongs, close echoes) go nowhere.
type discardConn struct{}

func (discardConn) Read([]byte) (int, error)         { return 0, net.ErrClosed }
func (discardConn) Write(p []byte) (int, error)      { return len(p), nil }
func (discardConn) Close() error                     { return nil }
func (discardConn) LocalAddr() net.Addr              { return nil }
func (discardConn) RemoteAddr() net.Addr             { return nil }
func (discardConn) SetDeadline(time.Time) error      { return nil }
func (discardConn) SetReadDeadline(time.Time) error  { return nil }
func (discardConn) SetWriteDeadline(time.Time) error { return nil }

func frame(fin bool, op byte, p []byte) []byte {
	b0 := op
	if fin {
		b0 |= 0x80
	}
	out := []byte{b0}
	switch {
	case len(p) < 126:
		out = append(out, byte(len(p)))
	case len(p) <= 0xFFFF:
		out = append(out, 126, 0, 0)
		binary.BigEndian.PutUint16(out[2:], uint16(len(p)))
	default:
		out = append(out, 127, 0, 0, 0, 0, 0, 0, 0, 0)
		binary.BigEndian.PutUint64(out[2:], uint64(len(p)))
	}
	return append(out, p...)
}

const fuzzMaxMsg = 1 << 16

// FuzzWSFraming feeds arbitrary bytes to the WebSocket reader as if Chrome
// had sent them: no panic, no message over the limit, and a stream that
// ends always ends the reader.
func FuzzWSFraming(f *testing.F) {
	msg := []byte(`{"id":1,"result":{}}`)
	f.Add(frame(true, opText, msg))
	f.Add(append(frame(false, opText, msg[:5]), append(frame(true, opPing, []byte("hi")), frame(true, opContinuation, msg[5:])...)...))
	f.Add(frame(true, opClose, []byte{3, 232}))
	f.Add([]byte{0x81, 127, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF})
	f.Add([]byte{0x81, 0x85, 1, 2, 3, 4, 'h', 'e', 'l', 'l', 'o'})
	f.Add(frame(true, opText, bytes.Repeat([]byte("x"), 70000)))
	f.Fuzz(func(t *testing.T, data []byte) {
		w := &wsConn{c: discardConn{}, br: bufio.NewReader(bytes.NewReader(data)), maxMsg: fuzzMaxMsg}
		for i := 0; ; i++ {
			m, err := w.ReadMessage()
			if err != nil {
				break
			}
			if len(m) > fuzzMaxMsg {
				t.Fatalf("message of %d bytes passed a %d-byte limit", len(m), fuzzMaxMsg)
			}
			if i > len(data) {
				t.Fatal("more messages than input bytes")
			}
		}
	})
}

// FuzzJSONRPC feeds arbitrary messages through the connection's read loop:
// replies to calls nobody made, events, garbage. The loop must not panic,
// must deliver every event to a subscriber, and must stop when the stream
// ends.
func FuzzJSONRPC(f *testing.F) {
	for _, s := range []string{
		`{"id":1,"result":{"x":1}}`,
		`{"id":7,"error":{"code":-32000,"message":"nope"}}`,
		`{"method":"Fetch.requestPaused","params":{"requestId":"1"},"sessionId":"S"}`,
		`{"id":0,"method":""}`, `[1,2]`, `null`, `{"id":"1"}`, `{`,
	} {
		f.Add([]byte(s), []byte(`{"method":"Page.loadEventFired"}`))
	}
	f.Fuzz(func(t *testing.T, a, b []byte) {
		var stream []byte
		want := 0
		for _, m := range [][]byte{a, b} {
			if len(m) > fuzzMaxMsg {
				return
			}
			stream = append(stream, frame(true, opText, m)...)
			var msg message
			if json.Unmarshal(m, &msg) == nil && msg.ID == 0 && msg.Method != "" {
				want++
			}
		}
		c := &Conn{ws: &wsConn{c: discardConn{}, br: bufio.NewReader(bytes.NewReader(stream)), maxMsg: fuzzMaxMsg},
			pending: map[int64]chan reply{}, subs: map[int]func(Event){}, done: make(chan struct{})}
		events := 0
		c.subs[0] = func(Event) { events++ }
		go c.readLoop()
		select {
		case <-c.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("the read loop did not stop when the stream ended")
		}
		if events != want {
			t.Fatalf("%d event(s) delivered, %d sent", events, want)
		}
	})
}
