package transport

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// DefaultCommandTimeout bounds a command when the caller's context has no
// deadline.
const DefaultCommandTimeout = 30 * time.Second

// MaxOutput caps each of stdout and stderr of one command.
const MaxOutput = 4 << 20

// MaxInput caps Command.Stdin. Ostoya sends only managed configuration
// files, which are far smaller (docs/adr/0011).
const MaxInput = 16 << 10

// ExitNotFound is the exit code reported when the program does not exist,
// matching the POSIX shell convention so local and SSH execution agree.
const ExitNotFound = 127

var (
	// ErrInvalidCommand reports a command that cannot be passed safely as an
	// argument vector.
	ErrInvalidCommand = errors.New("transport: invalid command")
	// ErrOutputTooLarge reports output beyond MaxOutput.
	ErrOutputTooLarge = errors.New("transport: command output too large")
	// ErrHostKey reports a missing or mismatching host key pin.
	ErrHostKey = errors.New("transport: host key not pinned or mismatched")
	// ErrNotLocal reports a non-local host given to the local connector.
	ErrNotLocal = errors.New("transport: host is not local")
)

// Command is a program and its argument vector. It is never interpreted by a
// local shell. Sudo runs it as "sudo -n -- Path Args...".
//
// Stdin, if not nil, is the whole standard input of the program, at most
// MaxInput bytes. It is never part of String, so it never reaches logs or
// errors.
type Command struct {
	Path  string
	Args  []string
	Sudo  bool
	Stdin []byte
}

// Result is the outcome of a command that ran. A non-zero ExitCode is not a
// transport error.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// Executor runs commands on one host.
type Executor interface {
	Run(ctx context.Context, c Command) (Result, error)
	Close() error
}

// Pinger is implemented by executors that can check that their connection is
// still alive without running a command. The SSH executor implements it.
type Pinger interface {
	Ping(ctx context.Context) error
}

// Connector opens an Executor for a host.
type Connector interface {
	Open(ctx context.Context, h Host) (Executor, error)
}

// Argv returns the full argument vector, including the sudo prefix. It also
// rejects a Stdin larger than MaxInput, so every executor enforces the cap.
func (c Command) Argv() ([]string, error) {
	if c.Path == "" {
		return nil, fmt.Errorf("%w: empty program", ErrInvalidCommand)
	}
	if len(c.Stdin) > MaxInput {
		return nil, fmt.Errorf("%w: standard input is %d bytes, limit %d", ErrInvalidCommand, len(c.Stdin), MaxInput)
	}
	argv := make([]string, 0, len(c.Args)+4)
	if c.Sudo {
		argv = append(argv, "sudo", "-n", "--")
	}
	argv = append(argv, c.Path)
	argv = append(argv, c.Args...)
	for _, a := range argv {
		if strings.ContainsAny(a, "\x00\n\r") {
			return nil, fmt.Errorf("%w: control character in argument", ErrInvalidCommand)
		}
	}
	return argv, nil
}

// String renders the command for logs. It contains only the argument vector,
// never output.
func (c Command) String() string {
	argv, err := c.Argv()
	if err != nil {
		return "<invalid command>"
	}
	return strings.Join(argv, " ")
}

func withDefaultTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, DefaultCommandTimeout)
}

// limitedBuffer collects up to MaxOutput bytes and records overflow.
type limitedBuffer struct {
	buf      []byte
	overflow bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	room := MaxOutput - len(b.buf)
	if len(p) > room {
		b.buf = append(b.buf, p[:max(room, 0)]...)
		b.overflow = true
		return len(p), nil
	}
	b.buf = append(b.buf, p...)
	return len(p), nil
}
