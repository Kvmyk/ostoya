// Package deploytest holds test doubles for the apply side of the crypto
// plugins.
package deploytest

import (
	"context"

	"github.com/Kvmyk/ostoya/internal/core/apply"
	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/transport"
)

// ApplyID is a well-formed transaction id for tests.
const ApplyID apply.ID = "0123456789abcdef0123456789abcdef"

// Fake is an apply.Deployer that records its calls.
type Fake struct {
	Applied    apply.Applied
	DeployErr  error
	RestoreErr error
	Deployed   []plan.Change
	Restored   []apply.Applied
}

// Deploy records c.
func (f *Fake) Deploy(_ context.Context, _ transport.Host, c plan.Change) (apply.Applied, error) {
	f.Deployed = append(f.Deployed, c)
	return f.Applied, f.DeployErr
}

// Restore records a.
func (f *Fake) Restore(_ context.Context, _ transport.Host, a apply.Applied) error {
	f.Restored = append(f.Restored, a)
	return f.RestoreErr
}
