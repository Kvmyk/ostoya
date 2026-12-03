package plan

import (
	"github.com/Kvmyk/ostoya/internal/core/policy"
)

type Change struct {
	ID      string
	HostID  string
	Service string
	Desired policy.Settings
}
