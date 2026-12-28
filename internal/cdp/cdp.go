// Package cdp is a small Chrome DevTools Protocol client built only on the
// standard library: a loopback-only WebSocket (ws.go), JSON-RPC calls and
// events over it (this file), and launching and stopping a local browser
// (browser.go). It implements the handful of commands hellhound uses and
// is not a general-purpose automation library.
package cdp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
)

// Event is a protocol event ("Network.requestWillBeSent") for one session
// (SessionID "" is the browser itself).
type Event struct {
	Method    string
	Params    json.RawMessage
	SessionID string
}

// Error is an error answer to a command.
type Error struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Method  string `json:"-"`
}

func (e *Error) Error() string { return fmt.Sprintf("cdp: %s: %s (%d)", e.Method, e.Message, e.Code) }

// ErrClosed is returned by calls on a closed connection.
var ErrClosed = errors.New("cdp: connection closed")

type message struct {
	ID        int64           `json:"id,omitempty"`
	Method    string          `json:"method,omitempty"`
	Params    json.RawMessage `json:"params,omitempty"`
	SessionID string          `json:"sessionId,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *Error          `json:"error,omitempty"`
}

type reply struct {
	result json.RawMessage
	err    error
}

// Conn is a DevTools connection: concurrent calls, and events delivered to
// subscribers in the order they arrive.
type Conn struct {
	ws     *wsConn
	nextID atomic.Int64

	mu       sync.Mutex
	pending  map[int64]chan reply
	subs     map[int]func(Event)
	nextSub  int
	closed   bool
	closeErr error
	done     chan struct{}
}

func newConn(ws *wsConn) *Conn {
	c := &Conn{ws: ws, pending: map[int64]chan reply{}, subs: map[int]func(Event){}, done: make(chan struct{})}
	go c.readLoop()
	return c
}

// Dial connects to a DevTools WebSocket URL (ws://127.0.0.1:port/...).
func Dial(ctx context.Context, wsURL string) (*Conn, error) {
	ws, err := dialWS(ctx, wsURL, 0)
	if err != nil {
		return nil, err
	}
	return newConn(ws), nil
}

func (c *Conn) readLoop() {
	var err error
	for {
		var data []byte
		data, err = c.ws.ReadMessage()
		if err != nil {
			break
		}
		var m message
		if json.Unmarshal(data, &m) != nil {
			continue // not ours to fail on: skip a malformed message
		}
		if m.ID != 0 {
			c.mu.Lock()
			ch := c.pending[m.ID]
			delete(c.pending, m.ID)
			c.mu.Unlock()
			if ch != nil {
				if m.Error != nil {
					ch <- reply{err: m.Error}
				} else {
					ch <- reply{result: m.Result}
				}
			}
			continue
		}
		if m.Method != "" {
			ev := Event{Method: m.Method, Params: m.Params, SessionID: m.SessionID}
			c.mu.Lock()
			subs := make([]func(Event), 0, len(c.subs))
			for _, fn := range c.subs {
				subs = append(subs, fn)
			}
			c.mu.Unlock()
			for _, fn := range subs {
				fn(ev)
			}
		}
	}
	if err == io.EOF {
		err = ErrClosed
	}
	c.shutdown(err)
}

func (c *Conn) shutdown(err error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed, c.closeErr = true, err
	pending := c.pending
	c.pending = map[int64]chan reply{}
	c.mu.Unlock()
	for _, ch := range pending {
		ch <- reply{err: ErrClosed}
	}
	close(c.done)
}

// Subscribe calls fn for every event (from the read goroutine: fn must not
// block or make calls itself) until the returned function is called.
func (c *Conn) Subscribe(fn func(Event)) (unsubscribe func()) {
	c.mu.Lock()
	id := c.nextSub
	c.nextSub++
	c.subs[id] = fn
	c.mu.Unlock()
	return func() {
		c.mu.Lock()
		delete(c.subs, id)
		c.mu.Unlock()
	}
}

// Call sends method with params to the session (or the browser, for "")
// and decodes the answer into result (which may be nil).
func (c *Conn) Call(ctx context.Context, sessionID, method string, params, result any) error {
	var raw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		raw = b
	}
	id := c.nextID.Add(1)
	ch := make(chan reply, 1)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClosed
	}
	c.pending[id] = ch
	c.mu.Unlock()

	b, err := json.Marshal(message{ID: id, Method: method, Params: raw, SessionID: sessionID})
	if err != nil {
		return err
	}
	if err := c.ws.WriteText(b); err != nil {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return fmt.Errorf("cdp: %s: %w", method, err)
	}
	select {
	case r := <-ch:
		if r.err != nil {
			var pe *Error
			if errors.As(r.err, &pe) {
				pe.Method = method
			}
			return r.err
		}
		if result != nil && len(r.result) > 0 {
			return json.Unmarshal(r.result, result)
		}
		return nil
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return ctx.Err()
	}
}

// Done is closed when the connection ends.
func (c *Conn) Done() <-chan struct{} { return c.done }

// Close ends the connection.
func (c *Conn) Close() error {
	err := c.ws.Close()
	<-c.done
	return err
}
