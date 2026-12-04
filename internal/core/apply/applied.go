package apply

import (
	"time"
)

// Applied records a deployed change. It holds identifiers, hashes and the
// rollback deadline, never file content.
type Applied struct {
	ChangeID         string
	HostID           string
	BackupRef        string
	BackupSHA256     [32]byte
	RollbackDeadline time.Time

	// ApplyID identifies the transaction on the host.
	ApplyID ID
	// Service is "sshd", "nginx" or "caddy".
	Service string
	// Path is the managed file the change wrote.
	Path string
	// Existed reports whether Path existed before the change.
	Existed bool
	// AfterSHA256 is the checksum of the content written to Path.
	AfterSHA256 [32]byte
	// Timer names the dead man's switch: "systemd" or "detached".
	Timer string
}
