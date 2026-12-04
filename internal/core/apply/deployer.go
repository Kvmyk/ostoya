package apply

import (
	"context"

	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/transport"
)

// HelperPath is the only program Ostoya runs as root to change a host.
const HelperPath = "/usr/local/libexec/ostoya-apply"

// ID is an apply transaction id: 32 lowercase hex characters.
type ID string

// Deployer runs the transactional deployment of SPEC section 9.
type Deployer interface {
	// Deploy applies c to h. The rollback timer stays armed until the
	// change is confirmed.
	Deploy(ctx context.Context, h transport.Host, c plan.Change) (Applied, error)
	// Restore rolls a back.
	Restore(ctx context.Context, h transport.Host, a Applied) error
}
