package cdp

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// A minimal RFC 6455 WebSocket client: exactly what the DevTools protocol
// needs and nothing more. Text and binary messages (fragmented or not),
// ping/pong and close; no extensions, no compression, no TLS — Chrome's
// DevTools endpoint is plain ws:// on the loopback interface, and this
// client refuses any other host, so it can never be pointed at the network.

// wsGUID is the fixed value the server's Sec-WebSocket-Accept is built from.
const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// Frame opcodes.
const (
	opContinuation = 0x0
	opText         = 0x1
	opBinary       = 0x2
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xA
)

// ErrMessageTooLarge is returned when a message exceeds the read limit.
var ErrMessageTooLarge = errors.New("cdp: websocket message too large")

// wsConn is one client connection.
type wsConn struct {
	c      net.Conn
	br     *bufio.Reader
	wmu    sync.Mutex // one writer at a time: frames must not interleave
	maxMsg int64
	closed bool
}

// isLoopback reports whether host (no port) is a loopback name or address.
func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// dialWS opens a WebSocket to a ws:// URL on the loopback interface.
// maxMsg bounds a single incoming message (0: 64 MiB).
func dialWS(ctx context.Context, rawURL string, maxMsg int64) (*wsConn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "ws" {
		return nil, fmt.Errorf("cdp: only ws:// is supported, not %q", u.Scheme)
	}
	if !isLoopback(u.Hostname()) {
		return nil, fmt.Errorf("cdp: refusing to connect to %q: the DevTools endpoint must be on the loopback interface", u.Hostname())
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	keyRaw := make([]byte, 16)
	rand.Read(keyRaw)
	key := base64.StdEncoding.EncodeToString(keyRaw)
	path := u.RequestURI()
	req := "GET " + path + " HTTP/1.1\r\nHost: " + u.Host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\n\r\n"
	if _, err := io.WriteString(c, req); err != nil {
		c.Close()
		return nil, err
	}
	br := bufio.NewReaderSize(c, 64<<10)
	resp, err := http.ReadResponse(br, &http.Request{Method: "GET"})
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("cdp: websocket handshake: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		c.Close()
		return nil, fmt.Errorf("cdp: websocket handshake: status %d", resp.StatusCode)
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != acceptKey(key) {
		c.Close()
		return nil, errors.New("cdp: websocket handshake: wrong Sec-WebSocket-Accept")
	}
	c.SetDeadline(time.Time{})
	if maxMsg <= 0 {
		maxMsg = 64 << 20
	}
	return &wsConn{c: c, br: br, maxMsg: maxMsg}, nil
}

func acceptKey(key string) string {
	h := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

// writeFrame sends one masked frame (clients must mask, RFC 6455 5.3).
func (w *wsConn) writeFrame(op byte, payload []byte) error {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	if w.closed {
		return net.ErrClosed
	}
	hdr := make([]byte, 0, 14)
	hdr = append(hdr, 0x80|op) // FIN: never fragment what we send
	n := len(payload)
	switch {
	case n <= 125:
		hdr = append(hdr, 0x80|byte(n))
	case n <= 0xFFFF:
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n))
	default:
		hdr = append(hdr, 0x80|127)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}
	var mask [4]byte
	rand.Read(mask[:])
	hdr = append(hdr, mask[:]...)
	buf := make([]byte, len(hdr)+n)
	copy(buf, hdr)
	for i, b := range payload {
		buf[len(hdr)+i] = b ^ mask[i&3]
	}
	// A browser that stops reading (hung, or stopped by a debugger) must
	// not hold a write, and with it the caller and Close, forever.
	w.c.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := w.c.Write(buf)
	return err
}

// writeTimeout bounds one frame write. DevTools reads continuously; a frame
// it has not taken in this long will never be taken.
var writeTimeout = 10 * time.Second

// WriteText sends one text message.
func (w *wsConn) WriteText(p []byte) error { return w.writeFrame(opText, p) }

// ReadMessage returns the next complete text or binary message, answering
// pings along the way. It returns io.EOF after the peer closes.
func (w *wsConn) ReadMessage() ([]byte, error) {
	var msg []byte
	started := false
	for {
		fin, op, payload, err := w.readFrame()
		if err != nil {
			return nil, err
		}
		switch op {
		case opPing:
			if err := w.writeFrame(opPong, payload); err != nil {
				return nil, err
			}
			continue
		case opPong:
			continue
		case opClose:
			w.writeFrame(opClose, closePayload(payload))
			w.markClosed()
			return nil, io.EOF
		case opText, opBinary:
			if started {
				return nil, errors.New("cdp: websocket: new message inside a fragmented one")
			}
			started = true
		case opContinuation:
			if !started {
				return nil, errors.New("cdp: websocket: continuation without a message")
			}
		default:
			return nil, fmt.Errorf("cdp: websocket: unknown opcode %d", op)
		}
		if int64(len(msg))+int64(len(payload)) > w.maxMsg {
			return nil, ErrMessageTooLarge
		}
		msg = append(msg, payload...)
		if fin {
			return msg, nil
		}
	}
}

// closePayload echoes the status code of a close frame (RFC 6455 5.5.1).
func closePayload(p []byte) []byte {
	if len(p) >= 2 {
		return p[:2]
	}
	return nil
}

// readFrame reads one frame. Server frames must not be masked, control
// frames must be short and unfragmented, and no frame may exceed the
// message limit — checked before the payload is allocated.
func (w *wsConn) readFrame() (fin bool, op byte, payload []byte, err error) {
	var h [2]byte
	if _, err = io.ReadFull(w.br, h[:]); err != nil {
		return
	}
	fin, op = h[0]&0x80 != 0, h[0]&0x0F
	if h[0]&0x70 != 0 {
		return false, 0, nil, errors.New("cdp: websocket: reserved bits set (no extension was negotiated)")
	}
	if h[1]&0x80 != 0 {
		return false, 0, nil, errors.New("cdp: websocket: server frames must not be masked")
	}
	n := uint64(h[1] & 0x7F)
	switch n {
	case 126:
		var b [2]byte
		if _, err = io.ReadFull(w.br, b[:]); err != nil {
			return
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err = io.ReadFull(w.br, b[:]); err != nil {
			return
		}
		n = binary.BigEndian.Uint64(b[:])
	}
	if op >= opClose && (n > 125 || !fin) {
		return false, 0, nil, errors.New("cdp: websocket: invalid control frame")
	}
	if n > uint64(w.maxMsg) {
		return false, 0, nil, ErrMessageTooLarge
	}
	payload = make([]byte, n)
	_, err = io.ReadFull(w.br, payload)
	return
}

func (w *wsConn) markClosed() {
	w.wmu.Lock()
	w.closed = true
	w.wmu.Unlock()
}

// Close sends a normal-closure frame and closes the connection.
func (w *wsConn) Close() error {
	w.writeFrame(opClose, []byte{0x03, 0xE8}) // 1000: normal closure
	w.markClosed()
	return w.c.Close()
}
