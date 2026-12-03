// Package transporttest provides a recording fake transport for tests.
package transporttest

import (
	"context"
	"sync"

	"github.com/Kvmyk/ostoya/internal/core/transport"
)

// Fake is a Connector and Executor that answers commands from a table keyed
// by Command.String() and records every command it receives. Unknown
// commands exit with transport.ExitNotFound.
type Fake struct {
	Responses map[string]transport.Result
	OpenErr   error

	mu    sync.Mutex
	calls []transport.Command
}

// Open returns the fake itself.
func (f *Fake) Open(context.Context, transport.Host) (transport.Executor, error) {
	if f.OpenErr != nil {
		return nil, f.OpenErr
	}
	return f, nil
}

// Run records c and returns the configured result.
func (f *Fake) Run(_ context.Context, c transport.Command) (transport.Result, error) {
	if _, err := c.Argv(); err != nil {
		return transport.Result{}, err
	}
	f.mu.Lock()
	f.calls = append(f.calls, c)
	f.mu.Unlock()
	if r, ok := f.Responses[c.String()]; ok {
		return r, nil
	}
	return transport.Result{ExitCode: transport.ExitNotFound}, nil
}

// Close does nothing.
func (f *Fake) Close() error { return nil }

// Calls returns the commands run so far.
func (f *Fake) Calls() []transport.Command {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]transport.Command(nil), f.calls...)
}

// Stdout is a successful result with the given standard output.
func Stdout(s string) transport.Result { return transport.Result{Stdout: []byte(s)} }

// Stderr is a successful result with the given standard error.
func Stderr(s string) transport.Result { return transport.Result{Stderr: []byte(s)} }
