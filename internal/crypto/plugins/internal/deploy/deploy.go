// Package deploy holds the parts of Apply, Verify and Rollback shared by the
// crypto plugins. The transaction itself (SPEC section 9) belongs to the
// apply.Deployer; this package decides what may be handed to it and checks
// the health of a service afterwards.
package deploy

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/apply"
	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/hostcmd"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/managed"
)

// Health check timing: a reload is asynchronous, so a check is repeated
// until it passes or the window closes.
const (
	DefaultWindow   = 30 * time.Second
	DefaultInterval = time.Second
	recheckTimeout  = time.Minute
)

// Target is the service a plugin may change and its managed file.
type Target struct {
	Service string
	File    managed.File
}

func (t Target) invalid(reason string) error {
	return fmt.Errorf("%s: %w: %s", t.Service, plugins.ErrInvalidChange, reason)
}

// Check validates c without contacting the host and returns the lists of
// c.After. Errors never quote file content.
func (t Target) Check(h transport.Host, c plan.Change) ([][]string, error) {
	switch {
	case c.Service != t.Service:
		return nil, t.invalid("the change is for another service")
	case h.ID == "" || c.HostID != h.ID || c.ID != h.ID+"/"+t.Service:
		return nil, t.invalid("the change is for another host")
	case c.Path != t.File.Path:
		return nil, t.invalid("the change does not write the managed file")
	case len(c.After) == 0:
		return nil, t.invalid("the new content is empty")
	case !c.Exists && len(c.Before) != 0:
		return nil, t.invalid("previous content given for an absent file")
	}
	if _, ok := t.File.Parse(c.Before); !ok {
		return nil, t.invalid("the previous content is not a managed file")
	}
	lists, ok := t.File.Parse(c.After)
	if !ok {
		return nil, t.invalid("the new content is not a managed file")
	}
	return lists, nil
}

// current checks over a new connection that the managed file on the host is
// still the one the change was planned against (docs/adr/0008).
func (t Target) current(ctx context.Context, conn transport.Connector, h transport.Host, c plan.Change) error {
	ctx, cancel := context.WithTimeout(ctx, recheckTimeout)
	defer cancel()
	e, err := conn.Open(ctx, h)
	if err != nil {
		return fmt.Errorf("%s: re-check %s on %s: %w", t.Service, c.Path, h.ID, err)
	}
	defer func() { _ = e.Close() }()
	mf, err := t.File.Inspect(ctx, e)
	if err != nil {
		return fmt.Errorf("%s: re-check on %s: %w", t.Service, h.ID, err)
	}
	switch mf.Status {
	case inventory.ManagedAbsent:
		if !c.Exists {
			return nil
		}
	case inventory.ManagedPresent:
		if c.Exists && sha256.Sum256(mf.Content) == sha256.Sum256(c.Before) {
			return nil
		}
	default:
		return fmt.Errorf("%s: %s: %w: %s", t.Service, c.Path, plugins.ErrManagedFile, mf.Status)
	}
	return fmt.Errorf("%s: %s on %s: %w", t.Service, c.Path, h.ID, plugins.ErrStaleChange)
}

// Apply re-validates c and hands it to d. The Applied value of a failed
// deployment is returned with the error.
func Apply(ctx context.Context, d apply.Deployer, conn transport.Connector, t Target, h transport.Host, c plan.Change) (apply.Applied, error) {
	if d == nil {
		return apply.Applied{}, hostcmd.NotImplemented(t.Service, "apply without a deployer")
	}
	if _, err := t.Check(h, c); err != nil {
		return apply.Applied{}, err
	}
	if err := t.current(ctx, conn, h, c); err != nil {
		return apply.Applied{}, err
	}
	a, err := d.Deploy(ctx, h, c)
	if err != nil {
		return a, fmt.Errorf("%s: apply on %s: %w", t.Service, h.ID, err)
	}
	return a, nil
}

// Rollback checks that a belongs to this service and host and restores it.
func Rollback(ctx context.Context, d apply.Deployer, t Target, h transport.Host, a apply.Applied) error {
	switch {
	case d == nil:
		return hostcmd.NotImplemented(t.Service, "rollback without a deployer")
	case a.Service != t.Service || a.Path != t.File.Path:
		return t.invalid("the applied change is for another service or file")
	case h.ID == "" || a.HostID != h.ID:
		return t.invalid("the applied change is for another host")
	}
	if _, err := apply.ParseID(string(a.ApplyID)); err != nil {
		return t.invalid("malformed apply id")
	}
	if err := d.Restore(ctx, h, a); err != nil {
		return fmt.Errorf("%s: rollback on %s: %w", t.Service, h.ID, err)
	}
	return nil
}

// finalError marks a failed check that must not be repeated.
type finalError struct{ err error }

func (e finalError) Error() string { return e.err.Error() }
func (e finalError) Unwrap() error { return e.err }

// Final makes Retry give up and report err.
func Final(err error) error { return finalError{err} }

// NetworkFailure reports a connection that was refused, cut or timed out, as
// opposed to an answer from the other side.
func NetworkFailure(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) || errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, context.DeadlineExceeded)
}

// Retry runs check until it succeeds, returns a Final error, window elapses
// or ctx ends. The final error matches plugins.ErrUnhealthy and the cause:
// the error of the last attempt that was not cut off by the window.
func Retry(ctx context.Context, window, interval time.Duration, check func(context.Context) error) error {
	if window <= 0 {
		window = DefaultWindow
	}
	if interval <= 0 {
		interval = DefaultInterval
	}
	ctx, cancel := context.WithTimeout(ctx, window)
	defer cancel()
	deadline, _ := ctx.Deadline()
	var cause error
	for {
		err := check(ctx)
		if err == nil {
			return nil
		}
		var final finalError
		if errors.As(err, &final) {
			return fmt.Errorf("%w: %w", plugins.ErrUnhealthy, err)
		}
		// Dialers enforce the deadline by the clock and can fail before
		// ctx.Err reports it.
		over := ctx.Err() != nil || !time.Now().Before(deadline)
		if cause == nil || !over {
			cause = err
		}
		if !over {
			select {
			case <-ctx.Done():
			case <-time.After(interval):
				continue
			}
		}
		return fmt.Errorf("%w: %w", plugins.ErrUnhealthy, cause)
	}
}
