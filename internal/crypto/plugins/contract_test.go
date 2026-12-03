package plugins

import (
	"context"
	"github.com/Kvmyk/ostoya/internal/core/apply"
	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
)

type stub struct{}

func (stub) Name() string                                         { return "" }
func (stub) Detect(context.Context, transport.Host) (bool, error) { return false, nil }
func (stub) Inspect(context.Context, transport.Host) (inventory.State, error) {
	return inventory.State{}, nil
}
func (stub) Plan(context.Context, inventory.State, policy.Profile) ([]plan.Change, error) {
	return nil, nil
}
func (stub) Apply(context.Context, transport.Host, plan.Change) (apply.Applied, error) {
	return apply.Applied{}, nil
}
func (stub) Verify(context.Context, transport.Host, plan.Change) error     { return nil }
func (stub) Rollback(context.Context, transport.Host, apply.Applied) error { return nil }

var _ Plugin = stub{}
