package apply

import (
	"time"
)

// Applied describes one change deployed on one host. It never holds file
// content: the backup and the written bytes stay on the host, and only their
// SHA-256 digests reach the controller.
type Applied struct {
	// ApplyID is the transaction the change belongs to.
	ApplyID  ID
	ChangeID string
	HostID   string
	// Service is sshd, nginx or caddy, and Path is its fixed managed file.
	Service string
	Path    string
	// BackupRef is an opaque reference to the host-local backup.
	BackupRef string
	// Existed reports whether Path existed before the change. If it did not,
	// BackupSHA256 is zero and a rollback removes the file.
	Existed      bool
	BackupSHA256 [32]byte
	// AfterSHA256 is the digest of the bytes written to Path.
	AfterSHA256 [32]byte
	// RollbackDeadline is when the dead man's switch on the host restores
	// the backup unless the change is confirmed.
	RollbackDeadline time.Time
	// Timer is the dead man's switch in use: "systemd" or "detached".
	Timer string
}
