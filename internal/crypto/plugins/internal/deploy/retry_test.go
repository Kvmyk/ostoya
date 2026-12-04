package deploy

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
)

// lateTimer has a deadline whose timer has not fired yet. A dialer enforces
// the deadline by the clock, so it can fail before the context reports that
// it ended.
type lateTimer struct {
	context.Context
	deadline time.Time
}

func (c lateTimer) Deadline() (time.Time, bool) { return c.deadline, true }

// The attempt cut off by the window must not hide the cause seen before it.
func TestRetryKeepsTheCauseWhenTheWindowCutsAnAttempt(t *testing.T) {
	cause, cutOff := errors.New("cause"), errors.New("dial: i/o timeout")
	ctx := lateTimer{context.Background(), time.Now().Add(200 * time.Millisecond)}
	n := 0
	err := Retry(ctx, time.Hour, time.Millisecond, func(context.Context) error {
		if n++; n == 1 {
			return cause
		}
		if n > 2 {
			t.Fatal("attempt after the deadline")
		}
		time.Sleep(time.Until(ctx.deadline) + time.Millisecond)
		return cutOff
	})
	if !errors.Is(err, plugins.ErrUnhealthy) || !errors.Is(err, cause) || errors.Is(err, cutOff) {
		t.Errorf("Retry = %v", err)
	}
}

func TestRetryStopsOnAFinalError(t *testing.T) {
	boom := errors.New("boom")
	n := 0
	err := Retry(context.Background(), time.Hour, time.Millisecond, func(context.Context) error {
		n++
		return Final(boom)
	})
	if n != 1 || !errors.Is(err, plugins.ErrUnhealthy) || !errors.Is(err, boom) {
		t.Errorf("Retry = %v after %d attempts", err, n)
	}
}
