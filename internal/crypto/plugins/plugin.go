package plugins

import (
	"context"
	"errors"
	"fmt"

	"github.com/Kvmyk/ostoya/internal/core/apply"
	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
)

type Plugin interface {
	Name() string
	Detect(context.Context, transport.Host) (bool, error)
	Inspect(context.Context, transport.Host) (inventory.State, error)
	Plan(context.Context, inventory.State, policy.Profile) ([]plan.Change, error)
	Apply(context.Context, transport.Host, plan.Change) (apply.Applied, error)
	Verify(context.Context, transport.Host, plan.Change) error
	Rollback(context.Context, transport.Host, apply.Applied) error
}

// ErrNotImplemented is returned by plugin operations scheduled for a later
// stage (Apply, Verify and Rollback in K3).
var ErrNotImplemented = errors.New("plugins: operation not implemented yet")

// ErrCannotReachLevel reports that no change the service supports reaches
// the profile's minimum level without lowering the current protection. Plan
// returns it with no changes; it never proposes a weaker configuration.
var ErrCannotReachLevel = errors.New("plugins: cannot reach the profile's minimum level")

// ErrManagedFile reports that the managed file cannot be planned safely
// because it is unsafe, foreign, unreadable or was not inspected. Its
// content is never part of the error.
var ErrManagedFile = errors.New("plugins: managed file cannot be replaced safely")

// LevelError is the error Plan returns when the minimum level cannot be
// reached. It matches ErrCannotReachLevel with errors.Is. Reason contains only
// fixed text, profile values and public algorithm names, never host output.
type LevelError struct {
	Service string
	Minimum int
	Reason  string
}

func (e *LevelError) Error() string {
	return fmt.Sprintf("%s: cannot reach minimum level %d: %s", e.Service, e.Minimum, e.Reason)
}

// Unwrap returns ErrCannotReachLevel.
func (e *LevelError) Unwrap() error { return ErrCannotReachLevel }
