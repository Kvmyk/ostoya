package sshd

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/core/transport/transporttest"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
)

// flakyLogin fails the first failures logins with err and counts attempts.
type flakyLogin struct {
	fake     transporttest.Fake
	err      error
	failures int
	opens    int
}

func (f *flakyLogin) Open(ctx context.Context, h transport.Host) (transport.Executor, error) {
	if f.opens++; f.opens <= f.failures {
		return nil, f.err
	}
	return f.fake.Open(ctx, h)
}

// A rejected login or host key is final: repeating it cannot help and may
// get the controller penalised or banned. A refused or cut connection is
// retried, because sshd restarts its listener on reload.
func TestVerifyRetriesOnlyNetworkLoginFailures(t *testing.T) {
	for name, c := range map[string]struct {
		err   error
		opens int
		ok    bool
	}{
		"authentication": {errors.New("ssh: unable to authenticate"), 1, false},
		"host key":       {transport.ErrHostKey, 1, false},
		"refused":        {&net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}, 3, true},
		"closed":         {io.EOF, 3, true},
	} {
		h := kexServer(t, "curve25519-sha256")
		conn := &flakyLogin{err: c.err, failures: 2}
		conn.fake.Responses = map[string]transport.Result{loginCheck.String(): {}}
		p := New(conn)
		p.window, p.interval = 10*time.Second, 10*time.Millisecond
		err := p.Verify(context.Background(), h, kexChange(t, h, "curve25519-sha256"))
		if conn.opens != c.opens || (err == nil) != c.ok {
			t.Errorf("%s: Verify = %v after %d logins, want %d", name, err, conn.opens, c.opens)
		}
		if !c.ok && (!errors.Is(err, c.err) || !errors.Is(err, plugins.ErrUnhealthy)) {
			t.Errorf("%s: cause lost: %v", name, err)
		}
	}
}
