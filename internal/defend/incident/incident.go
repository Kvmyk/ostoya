package incident

import (
	"net/netip"
	"time"
)

type Incident struct {
	ID                  string
	Host                string
	SourceIP            netip.Addr
	Confidence          string
	Timeline            []Occurrence
	Attack              []string
	Atlas               []string
	ProposedResponseIDs []string
	AppliedResponseIDs  []string
}

type Occurrence struct {
	Time        time.Time
	EventID     string
	DetectionID string
}
