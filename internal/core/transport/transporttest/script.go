package transporttest

import (
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/Kvmyk/ostoya/internal/core/transport"
)

// ErrDropped is returned by a Session whose connection was dropped with Drop
// or closed with Close.
var ErrDropped = errors.New("transporttest: connection dropped")

// Call is one command run through a Script, with the session it ran on.
type Call struct {
	Host    transport.Host
	Session int
	Command transport.Command
}

// Script is a Connector whose every Open returns a new Session, as a real SSH
// connector does. Handle answers each command. It is safe for concurrent use.
type Script struct {
	// Handle answers a command run on session number n (1-based, counted
	// over all hosts). A nil Handle answers every command with exit 127.
	Handle func(h transport.Host, n int, c transport.Command) (transport.Result, error)
	// OnOpen, if set, may refuse to open a session for h.
	OnOpen func(h transport.Host) error

	mu       sync.Mutex
	sessions []*Session
	calls    []Call
}

// Session is one connection opened by a Script. It implements
// transport.Executor and transport.Pinger.
type Session struct {
	Host transport.Host
	N    int

	script  *Script
	closed  bool
	dropped bool
}

// Open returns a new Session for h unless OnOpen refuses it.
func (s *Script) Open(ctx context.Context, h transport.Host) (transport.Executor, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.OnOpen != nil {
		if err := s.OnOpen(h); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	x := &Session{Host: h, N: len(s.sessions) + 1, script: s}
	s.sessions = append(s.sessions, x)
	return x, nil
}

// Sessions returns every session opened so far, in order.
func (s *Script) Sessions() []*Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.sessions)
}

// Calls returns every command run so far, in order.
func (s *Script) Calls() []Call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

// Run validates c like a real executor, records it and asks Handle.
func (x *Session) Run(ctx context.Context, c transport.Command) (transport.Result, error) {
	if _, err := c.Argv(); err != nil {
		return transport.Result{}, err
	}
	if err := ctx.Err(); err != nil {
		return transport.Result{}, err
	}
	s := x.script
	s.mu.Lock()
	if x.closed || x.dropped {
		s.mu.Unlock()
		return transport.Result{}, ErrDropped
	}
	s.calls = append(s.calls, Call{Host: x.Host, Session: x.N, Command: c})
	s.mu.Unlock()
	if s.Handle == nil {
		return transport.Result{ExitCode: transport.ExitNotFound}, nil
	}
	return s.Handle(x.Host, x.N, c)
}

// Ping fails once the session is closed or dropped.
func (x *Session) Ping(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	x.script.mu.Lock()
	defer x.script.mu.Unlock()
	if x.closed || x.dropped {
		return ErrDropped
	}
	return nil
}

// Close closes the session. Closing twice is not an error.
func (x *Session) Close() error {
	x.script.mu.Lock()
	defer x.script.mu.Unlock()
	x.closed = true
	return nil
}

// Drop simulates a connection lost without Close: every later Run and Ping
// fails.
func (x *Session) Drop() {
	x.script.mu.Lock()
	defer x.script.mu.Unlock()
	x.dropped = true
}

// Closed reports whether Close was called.
func (x *Session) Closed() bool {
	x.script.mu.Lock()
	defer x.script.mu.Unlock()
	return x.closed
}
