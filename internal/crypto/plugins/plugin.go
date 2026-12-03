package plugins

import (
	"context"
	"errors"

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
// stage (Plan in K2, Apply, Verify and Rollback in K3).
var ErrNotImplemented = errors.New("plugins: operation not implemented yet")
