package apply

import (
	"time"
)

type Applied struct {
	ChangeID         string
	HostID           string
	BackupRef        string
	BackupSHA256     [32]byte
	RollbackDeadline time.Time
}
