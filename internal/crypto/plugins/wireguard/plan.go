package wireguard

import (
	"strconv"

	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/level"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/planning"
)

// planWireGuard plans preshared keys. A PSK has to be installed on both ends
// of a peer at the same time (SPEC section 9), so the plan for each endpoint
// carries a pending action instead of a file. K4 performs it; key material
// is never part of a plan, a change or an error.
func planWireGuard(s inventory.State, p policy.Profile) ([]plan.Change, error) {
	pl, err := planning.New(Name, s, p)
	if err != nil {
		return nil, err
	}
	if s.Peers == 0 {
		return nil, pl.Unreachable("the interfaces have no peers")
	}
	present := planning.Candidate{Algorithm: level.WGPSK + ":present", Token: "present"}
	if pl.CurrentLevel() >= 2 {
		// Every peer already has a PSK. Its age is not visible to
		// inspection; rotation is K4.
		if _, err := pl.Project([]string{level.WGPSK}, nil, []planning.Candidate{present}); err != nil {
			return nil, err
		}
		return nil, nil
	}
	if !p.Spec.WireGuard.RequirePSK {
		if pl.Minimum <= pl.CurrentLevel() {
			return nil, nil
		}
		return nil, pl.Unreachable("the profile does not require preshared keys")
	}
	projected, err := pl.Project([]string{level.WGPSK}, nil, []planning.Candidate{present})
	if err != nil {
		return nil, err
	}
	detail := "provision a preshared key for each of the " + strconv.Itoa(s.Peers) + " peers on both endpoints at once"
	if d := p.Spec.WireGuard.PSKRotationDays; d > 0 {
		detail += " and rotate it every " + strconv.Itoa(d) + " days"
	}
	detail += " (K4); the key is generated on an endpoint and never leaves the two endpoints"
	return pl.ActionChange(projected, []plan.PendingAction{{Kind: plan.ActionWireGuardPSK, Detail: detail}}), nil
}
