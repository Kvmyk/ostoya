package apply

import (
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/transport"
)

// refuseOpens makes the new connections after the first (the original
// session) fail with err, count times.
func refuseOpens(f *fixture, count int, err error) *int {
	opens := 0
	next := f.sim.script.OnOpen
	f.sim.script.OnOpen = func(h transport.Host) error {
		opens++
		if opens > 1 && opens <= 1+count {
			return err
		}
		return next(h)
	}
	return &opens
}

// A reload of sshd closes its listener for a moment: the new connection of
// the health check is retried while the network refuses it.
func TestHealthRetriesAConnectionRefusedDuringReload(t *testing.T) {
	for name, refusal := range map[string]error{
		"refused": &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED},
		"closed":  io.EOF,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "a")
			refuseOpens(f, 2, refusal)
			res, err := f.apply()
			if err != nil || res.Outcome != OutcomeArmed {
				t.Fatalf("Apply = %+v, %v", res, err)
			}
		})
	}
}

// A host that stays unreachable still fails the health check, and only
// network failures are retried: a rejected login is not repeated.
func TestHealthConnectionRetryIsBounded(t *testing.T) {
	t.Run("stays refused", func(t *testing.T) {
		f := newFixture(t, "a")
		f.engine.StepTimeout = 2 * time.Second
		opens := refuseOpens(f, 1000, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED})
		res, err := f.apply()
		if !errors.Is(err, ErrRolledBack) || !errors.Is(err, ErrHealth) || res.Outcome != OutcomeRolledBack || *opens < 3 {
			t.Fatalf("Apply = %+v, %v after %d connections", res, err, *opens)
		}
	})
	t.Run("authentication", func(t *testing.T) {
		f := newFixture(t, "a")
		opens := refuseOpens(f, 1000, errors.New("ssh: unable to authenticate"))
		_, err := f.apply()
		if !errors.Is(err, ErrHealth) || *opens != 2 {
			t.Fatalf("Apply = %v after %d connections, want 2", err, *opens)
		}
	})
}
