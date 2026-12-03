package level

import (
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
)

// ErrNotAssessed reports that a state holds no key exchange information, so no
// level can be established. The accompanying result has level 0.
var ErrNotAssessed = errors.New("no key exchange was inspected")

// Status describes how the table judges one algorithm.
type Status string

// Verdict statuses.
const (
	Allowed   Status = "allowed"
	Forbidden Status = "forbidden"
	Unknown   Status = "unknown"
	Ignored   Status = "ignored"
)

// Verdict is the judgement of one enabled algorithm.
type Verdict struct {
	Algorithm string `json:"algorithm"`
	Category  string `json:"category"`
	Name      string `json:"name"`
	// Level is meaningful only for the Allowed and Forbidden statuses.
	Level  int    `json:"level"`
	Status Status `json:"status"`
	// AffectsLevel is false for ciphers and MACs, which are findings only.
	AffectsLevel bool `json:"affectsLevel"`
}

// Result is the classification of one service.
type Result struct {
	Level int
	// WeakestAccepted is the level of the weakest enabled key exchange.
	WeakestAccepted int
	Assessed        bool
	Algorithms      []Verdict
}

// Classify judges the enabled algorithms of s. The level is 0 if any enabled
// algorithm that affects the level is forbidden or unknown. Otherwise it is the
// level of the best enabled key exchange, and for WireGuard that of the worst
// peer. SupportedAlgorithms and the incoming Level are not read.
func (t Table) Classify(s inventory.State) (Result, error) {
	var (
		r                Result
		rejected         bool
		exchanges, peers []int
	)
	for _, algorithm := range s.Algorithms {
		v := t.judge(algorithm)
		r.Algorithms = append(r.Algorithms, v)
		switch {
		case v.Status == Ignored || !v.AffectsLevel:
		case v.Status != Allowed:
			rejected = true
		case v.Category == SSHKex || v.Category == TLSGroup:
			exchanges = append(exchanges, v.Level)
		case v.Category == WGPSK:
			peers = append(peers, v.Level)
		}
	}
	if rejected {
		r.Assessed = true
		return r, nil
	}
	all := append(append([]int{}, exchanges...), peers...)
	if len(all) == 0 {
		return r, ErrNotAssessed
	}
	r.Assessed = true
	r.Level = 3
	if len(exchanges) > 0 {
		r.Level = slices.Max(exchanges)
	}
	if len(peers) > 0 {
		r.Level = min(r.Level, slices.Min(peers))
	}
	r.WeakestAccepted = slices.Min(all)
	return r, nil
}

func (t Table) judge(algorithm string) Verdict {
	category, rest, _ := strings.Cut(algorithm, ":")
	name, size, sized := strings.Cut(rest, ":")
	v := Verdict{
		Algorithm:    algorithm,
		Category:     category,
		Name:         name,
		Status:       Unknown,
		AffectsLevel: category != SSHCipher && category != SSHMAC && category != TLSCipher,
	}
	k := key{category, name}
	if t.ignored[k] && !sized {
		v.Status, v.AffectsLevel = Ignored, false
		return v
	}
	e, ok := t.entries[k]
	if !ok {
		return v
	}
	bits := 0
	if sized {
		n, err := strconv.ParseUint(size, 10, 16)
		if err != nil || n == 0 {
			return v
		}
		bits = int(n)
	} else if e.requireBits {
		return v
	}
	v.Level = e.level
	if sized && bits < e.minBits {
		v.Level = 0
	}
	v.Status = Allowed
	if v.Level == 0 {
		v.Status = Forbidden
	}
	return v
}
