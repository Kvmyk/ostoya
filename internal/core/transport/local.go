package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os/exec"
)

// LocalConnector runs commands on the machine running ostoya. It accepts only
// hosts addressed as local, so a misconfigured remote host is never inspected
// locally by mistake.
type LocalConnector struct{}

// Open returns a local executor for a local host.
func (LocalConnector) Open(_ context.Context, h Host) (Executor, error) {
	switch h.Address {
	case "", "localhost", "127.0.0.1", "::1":
		return localExecutor{}, nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrNotLocal, h.Address)
	}
}

type localExecutor struct{}

func (localExecutor) Close() error { return nil }

// Run executes the argument vector directly, without a shell, with the C
// locale so that output parsing does not depend on translations.
func (localExecutor) Run(ctx context.Context, c Command) (Result, error) {
	argv, err := c.Argv()
	if err != nil {
		return Result{}, err
	}
	ctx, cancel := withDefaultTimeout(ctx)
	defer cancel()

	// #nosec G204 -- argv is a validated vector executed without a shell.
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	if c.Stdin != nil {
		cmd.Stdin = bytes.NewReader(c.Stdin)
	}
	var stdout, stderr limitedBuffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return Result{}, fmt.Errorf("transport: run %s: %w", argv[0], ctxErr)
	}
	if stdout.overflow || stderr.overflow {
		return Result{}, fmt.Errorf("transport: run %s: %w", argv[0], ErrOutputTooLarge)
	}
	res := Result{Stdout: stdout.buf, Stderr: stderr.buf}
	var exitErr *exec.ExitError
	switch {
	case runErr == nil:
	case errors.As(runErr, &exitErr):
		res.ExitCode = exitErr.ExitCode()
	case errors.Is(runErr, exec.ErrNotFound), errors.Is(runErr, fs.ErrNotExist):
		res.ExitCode = ExitNotFound
	default:
		return Result{}, fmt.Errorf("transport: run %s: %w", argv[0], runErr)
	}
	return res, nil
}
