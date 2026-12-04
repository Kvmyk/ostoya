package apply

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/transport"
)

// reconnectInterval separates the attempts to open the health connection.
const reconnectInterval = 500 * time.Millisecond

// openAfterReload opens the new connection of the health check. A reload of
// sshd closes its listener for a moment, so network failures are retried for
// half a step timeout; the rest of the step is left for the checks. Any
// other failure, such as a rejected login or host key, is final.
func (e *Engine) openAfterReload(ctx context.Context, h transport.Host) (transport.Executor, error) {
	until := time.Now().Add(e.stepTimeout() / 2)
	for {
		s, err := e.Conn.Open(ctx, h)
		if err == nil || !networkFailure(err) || !time.Now().Add(reconnectInterval).Before(until) {
			return s, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(reconnectInterval):
		}
	}
}

// networkFailure reports a connection that was refused or cut.
func networkFailure(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) || errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)
}
