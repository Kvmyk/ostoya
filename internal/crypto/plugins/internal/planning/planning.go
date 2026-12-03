// Package planning holds the rules shared by the Plan methods of the crypto
// plugins (docs/adr/0008):
//
//   - The best entry offered in each negotiated list (SSH key exchanges, TLS
//     groups) must reach the profile's minimum level. Level 1 entries may
//     follow as fallbacks; level 0 or unknown entries are never written.
//   - A plan never lowers protection: the projected level is at least the
//     current one, and no entry weaker than the weakest one currently
//     offered in a replaced list is added.
//   - A list entry is written only if the installed software supports it
//     (version constraints).
//
// When these rules leave nothing to write, Plan fails with a
// *plugins.LevelError and returns no change.
package planning

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/level"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/managed"
)

// Candidate is one entry of a negotiated list.
type Candidate struct {
	// Algorithm is the inventory form "category:name" judged by the level
	// table.
	Algorithm string
	// Token is the spelling written to the managed file.
	Token string
	// Level is filled in by Planner.Candidates.
	Level int
}

// Planner holds the inputs of one Plan call.
type Planner struct {
	Service string
	State   inventory.State
	Profile policy.Profile
	Minimum int

	table   level.Table
	current level.Result
	notes   []string
}

// New checks the inputs and classifies the current state.
func New(service string, s inventory.State, p policy.Profile) (*Planner, error) {
	if s.Service != service {
		return nil, fmt.Errorf("%s: plan: inventory is for service %q", service, s.Service)
	}
	t, err := level.Default()
	if err != nil {
		return nil, fmt.Errorf("%s: plan: %w", service, err)
	}
	pl := &Planner{Service: service, State: s, Profile: p, Minimum: p.Spec.MinimumLevel, table: t}
	if pl.Minimum < 1 || pl.Minimum > 3 {
		return nil, pl.Unreachable("the profile's minimumLevel must be 1 to 3")
	}
	pl.current, err = t.Classify(s)
	if err != nil && !errors.Is(err, level.ErrNotAssessed) {
		return nil, fmt.Errorf("%s: plan: %w", service, err)
	}
	return pl, nil
}

// Note records why a profile entry was left out. Notes are added to the
// reason of a later LevelError. They must hold only fixed text, profile values
// and public algorithm names.
func (pl *Planner) Note(format string, args ...any) {
	pl.notes = append(pl.notes, fmt.Sprintf(format, args...))
}

// Unreachable returns a *plugins.LevelError with the recorded notes.
func (pl *Planner) Unreachable(format string, args ...any) error {
	reason := fmt.Sprintf(format, args...)
	if len(pl.notes) > 0 {
		reason += " (" + strings.Join(pl.notes, "; ") + ")"
	}
	return &plugins.LevelError{Service: pl.Service, Minimum: pl.Minimum, Reason: reason}
}

// CurrentLevel is the level of the inspected state.
func (pl *Planner) CurrentLevel() int { return pl.current.Level }

// Allowed returns the level of a profile entry, or a LevelError if the level
// table forbids it or does not know it.
func (pl *Planner) Allowed(algorithm string) (int, error) {
	category, name, _ := strings.Cut(algorithm, ":")
	l, ok := pl.table.Lookup(category, name)
	if !ok || l < 1 {
		return 0, pl.Unreachable("the profile lists %s %q, which is forbidden or unknown", category, name)
	}
	return l, nil
}

// Rejected reports whether any current entry in category is forbidden or
// unknown.
func (pl *Planner) Rejected(category string) bool {
	for _, v := range pl.current.Algorithms {
		if v.Category == category && v.Status != level.Allowed && v.Status != level.Ignored {
			return true
		}
	}
	return false
}

// floor is the level of the weakest entry currently offered in category,
// or 0 if none is offered or any of them is forbidden or unknown.
func (pl *Planner) floor(category string) int {
	f := 4
	for _, v := range pl.current.Algorithms {
		if v.Category != category || v.Status == level.Ignored {
			continue
		}
		if v.Status != level.Allowed {
			return 0
		}
		f = min(f, v.Level)
	}
	if f == 4 {
		return 0
	}
	return f
}

// Candidates fills in the levels, drops duplicates and drops entries weaker
// than the weakest entry currently offered in the same category, so the
// plan cannot widen the list downwards. Order is kept: it is the profile's
// preference order.
func (pl *Planner) Candidates(in []Candidate) ([]Candidate, error) {
	var out []Candidate
	for _, c := range in {
		l, err := pl.Allowed(c.Algorithm)
		if err != nil {
			return nil, err
		}
		category, name, _ := strings.Cut(c.Algorithm, ":")
		if l < pl.floor(category) {
			pl.Note("%s is weaker than every %s offered now", name, category)
			continue
		}
		if slices.ContainsFunc(out, func(o Candidate) bool { return o.Token == c.Token || o.Algorithm == c.Algorithm }) {
			continue
		}
		c.Level = l
		out = append(out, c)
	}
	return out, nil
}

// RequireBest checks that the best candidate of a list reaches the minimum.
func (pl *Planner) RequireBest(what string, list []Candidate) error {
	if len(list) == 0 {
		return pl.Unreachable("no %s in the profile is supported", what)
	}
	best := 0
	for _, c := range list {
		best = max(best, c.Level)
	}
	if best < pl.Minimum {
		return pl.Unreachable("the best supported %s is level %d", what, best)
	}
	return nil
}

// Project returns the level the service reaches once the lists in replace
// are replaced by offered and the obligations covering the categories in
// pending are met. Pending categories are left out: they are judged by the
// later stage that performs the pending action. The result must reach the
// minimum and must not be lower than the current level.
func (pl *Planner) Project(replace, pending []string, offered ...[]Candidate) (int, error) {
	var algs []string
	for _, a := range pl.State.Algorithms {
		category, _, _ := strings.Cut(a, ":")
		if !slices.Contains(replace, category) && !slices.Contains(pending, category) {
			algs = append(algs, a)
		}
	}
	for _, list := range offered {
		for _, c := range list {
			algs = append(algs, c.Algorithm)
		}
	}
	r, err := pl.table.Classify(inventory.State{Algorithms: algs})
	if err != nil {
		return 0, pl.Unreachable("the projected configuration has no key exchange")
	}
	for _, v := range r.Algorithms {
		if v.AffectsLevel && v.Status != level.Allowed && v.Status != level.Ignored {
			return 0, pl.Unreachable("the retained setting %s is forbidden or unknown", v.Algorithm)
		}
	}
	if r.Level < pl.Minimum {
		return 0, pl.Unreachable("the projected level is %d", r.Level)
	}
	if r.Level < pl.current.Level {
		return 0, pl.Unreachable("the plan would lower the level from %d to %d", pl.current.Level, r.Level)
	}
	return r.Level, nil
}

// Tokens returns the managed file spellings of a list.
func Tokens(list []Candidate) []string {
	out := make([]string, len(list))
	for i, c := range list {
		out[i] = c.Token
	}
	return out
}

// FileChange builds the change that writes f. It returns no change if the
// file already has the rendered content and nothing is pending. The managed
// file must have been inspected and found absent or present; an unsafe,
// foreign or unreadable file is never replaced.
func (pl *Planner) FileChange(f managed.File, lists [][]string, projected int, actions []plan.PendingAction) ([]plan.Change, error) {
	mf := pl.State.ManagedFile
	if mf.Path != f.Path {
		return nil, fmt.Errorf("%s: %s: %w: not inspected", pl.Service, f.Path, plugins.ErrManagedFile)
	}
	switch mf.Status {
	case inventory.ManagedAbsent, inventory.ManagedPresent:
	default:
		return nil, fmt.Errorf("%s: %s: %w: %s", pl.Service, f.Path, plugins.ErrManagedFile, mf.Status)
	}
	after, err := f.Render(lists...)
	if err != nil {
		return nil, fmt.Errorf("%s: plan: %w", pl.Service, err)
	}
	exists := mf.Status == inventory.ManagedPresent
	if exists && bytes.Equal(mf.Content, after) && len(actions) == 0 {
		return nil, nil
	}
	c := pl.change(projected, actions)
	c.Path, c.Exists, c.After = f.Path, exists, after
	if exists {
		c.Before = bytes.Clone(mf.Content)
	}
	return []plan.Change{c}, nil
}

// ActionChange builds a change that only carries pending actions.
func (pl *Planner) ActionChange(projected int, actions []plan.PendingAction) []plan.Change {
	return []plan.Change{pl.change(projected, actions)}
}

func (pl *Planner) change(projected int, actions []plan.PendingAction) plan.Change {
	return plan.Change{
		ID:             pl.State.HostID + "/" + pl.Service,
		HostID:         pl.State.HostID,
		Service:        pl.Service,
		Desired:        pl.Profile.Spec,
		ProjectedLevel: projected,
		PendingActions: slices.Clone(actions),
	}
}

// CertificateAction returns the certificate obligation of a TLS service, if
// the profile sets certificate requirements. Inspection cannot see the
// certificate lifetime, so the obligation stays pending until K4 checks and
// reissues certificates.
func (pl *Planner) CertificateAction() (plan.PendingAction, bool) {
	c := pl.Profile.Spec.Certificates
	if c.KeyType == "" && c.MaxLifetimeDays == 0 {
		return plan.PendingAction{}, false
	}
	var want []string
	if c.KeyType != "" {
		want = append(want, "key type "+c.KeyType)
	}
	if c.MaxLifetimeDays > 0 {
		want = append(want, "lifetime at most "+strconv.Itoa(c.MaxLifetimeDays)+" days")
	}
	current := "unknown"
	var keys []string
	for _, a := range pl.State.Algorithms {
		if k, ok := strings.CutPrefix(a, level.CertKey+":"); ok {
			keys = append(keys, k)
		}
	}
	if len(keys) > 0 {
		current = strings.Join(keys, ", ")
	}
	return plan.PendingAction{
		Kind:   plan.ActionCertificate,
		Detail: "check that certificates meet " + strings.Join(want, " and ") + " and reissue them if not (K4); current certificate keys: " + current,
	}, true
}

// Version is a numeric software version.
type Version struct{ Major, Minor, Patch int }

// AtLeast reports whether v >= major.minor.patch.
func (v Version) AtLeast(major, minor, patch int) bool {
	return slices.Compare([]int{v.Major, v.Minor, v.Patch}, []int{major, minor, patch}) >= 0
}

// ParseVersion finds the "; "-separated part of an inventory Version that
// starts with prefix (for example "OpenSSH_", "OpenSSL " or "Go ") and parses
// the number after it: "10.0p2" is 10.0.0, "3.5.9" is 3.5.9.
func ParseVersion(version, prefix string) (Version, bool) {
	for _, part := range strings.Split(version, "; ") {
		rest, ok := strings.CutPrefix(part, prefix)
		if !ok {
			continue
		}
		var nums []int
		for len(nums) < 3 {
			end := 0
			for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
				end++
			}
			if end == 0 || end > 6 {
				break
			}
			n, err := strconv.Atoi(rest[:end])
			if err != nil {
				break
			}
			nums = append(nums, n)
			if end == len(rest) || rest[end] != '.' {
				break
			}
			rest = rest[end+1:]
		}
		if len(nums) < 2 {
			return Version{}, false
		}
		nums = append(nums, 0)
		return Version{nums[0], nums[1], nums[2]}, true
	}
	return Version{}, false
}
