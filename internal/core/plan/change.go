package plan

import (
	"github.com/Kvmyk/ostoya/internal/core/policy"
)

// Change is one planned modification of a service on one host. It holds only
// public configuration: the managed file written by Ostoya and actions that
// need a later, coordinated step. It never holds key material.
type Change struct {
	ID      string
	HostID  string
	Service string
	Desired policy.Settings

	// Path is the absolute path of the file Ostoya manages for the service.
	// It is empty for changes without a file, such as WireGuard PSKs.
	Path string
	// Exists reports whether Path existed when the host was inspected. If it
	// did not, Before is empty and the diff starts at /dev/null.
	Exists bool
	// Before is the content of Path at inspection time and After the content
	// the change writes. Both are rendered from the plugin's template.
	Before, After []byte
	// ProjectedLevel is the level of the service once After is in effect and
	// every pending action is complete.
	ProjectedLevel int
	// PendingActions are obligations outside the managed file. They are
	// reported, not performed, until the stage named in each action.
	PendingActions []PendingAction
}

// ActionKind identifies a pending action.
type ActionKind string

// Pending action kinds.
const (
	// ActionWireGuardPSK: a preshared key must be provisioned on both ends of
	// every peer at once (SPEC section 9). Stage K4.
	ActionWireGuardPSK ActionKind = "wireguard-psk"
	// ActionCertificate: the certificate key type and lifetime must be checked
	// against the profile and the certificate reissued if needed. Stage K4.
	ActionCertificate ActionKind = "certificate"
	// ActionSSHHostKey: the host keys offered by sshd differ from the profile
	// and need a key generated on the host or a coordinated switch. Stage K4.
	ActionSSHHostKey ActionKind = "ssh-host-key"
)

// PendingAction is an obligation that the change does not perform. Detail is
// a human-readable sentence built from profile values and public algorithm
// names only.
type PendingAction struct {
	Kind   ActionKind
	Detail string
}

// UnifiedDiff renders the change as a unified diff of the managed file. It
// is empty when the change has no file or the content is unchanged.
func (c Change) UnifiedDiff() string {
	if c.Path == "" {
		return ""
	}
	from := c.Path
	if !c.Exists {
		from = "/dev/null"
	}
	return Unified(from, c.Path, c.Before, c.After)
}
