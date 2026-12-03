package report

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/level"
)

// Source tells how a state was observed.
type Source string

// Observation sources.
const (
	SourceProbe   Source = "probe"
	SourceInspect Source = "inspect"
)

// Observation is one service as seen by a probe or an inspection.
type Observation struct {
	State  inventory.State
	Source Source
}

// ScanError describes a target or service that could not be scanned.
type ScanError struct {
	Target  string `json:"target"`
	Message string `json:"message"`
}

// Input is everything New needs. State.Level of the observations is ignored.
type Input struct {
	Version      string
	Time         time.Time
	Table        level.Table
	Observations []Observation
	Errors       []ScanError
}

type asset struct {
	state  inventory.State
	source Source
	result level.Result
}

// Report is a validated and classified scan result.
type Report struct {
	version string
	time    time.Time
	table   level.Info
	target  int
	assets  []asset
	errors  []ScanError
}

// New validates the input and classifies every observation. A service that
// cannot be assessed is also listed as a scan error.
func New(in Input) (*Report, error) {
	if err := checkField("tool version", in.Version, printable(in.Version, 128)); err != nil {
		return nil, err
	}
	r := &Report{version: in.Version, time: in.Time.UTC(), table: in.Table.Info(), target: in.Table.TargetLevel()}
	for i, o := range in.Observations {
		a, err := newAsset(o)
		if err != nil {
			return nil, fmt.Errorf("observation %d: %w", i, err)
		}
		a.result, err = in.Table.Classify(a.state)
		switch {
		case errors.Is(err, level.ErrNotAssessed):
			r.errors = append(r.errors, ScanError{Target: a.name(), Message: "not assessed: " + err.Error()})
		case err != nil:
			return nil, fmt.Errorf("observation %d: classify: %w", i, err)
		}
		a.state.Level = a.result.Level
		r.assets = append(r.assets, a)
	}
	for _, e := range in.Errors {
		r.errors = append(r.errors, ScanError{Target: SanitizeMessage(e.Target), Message: SanitizeMessage(e.Message)})
	}
	slices.SortFunc(r.assets, compareAssets)
	slices.SortFunc(r.errors, func(a, b ScanError) int {
		return cmp.Or(strings.Compare(a.Target, b.Target), strings.Compare(a.Message, b.Message))
	})
	return r, nil
}

// compareAssets is a total order, so output does not depend on input order.
func compareAssets(a, b asset) int {
	return cmp.Or(
		strings.Compare(a.state.HostID, b.state.HostID),
		strings.Compare(a.state.Service, b.state.Service),
		strings.Compare(string(a.source), string(b.source)),
		strings.Compare(a.state.Version, b.state.Version),
		slices.Compare(a.state.Algorithms, b.state.Algorithms),
		slices.Compare(a.state.SupportedAlgorithms, b.state.SupportedAlgorithms),
		slices.Compare(a.state.PublicFingerprints, b.state.PublicFingerprints),
	)
}

// checkField rejects key material before looking at the format. The returned
// errors name the field and never include its value.
func checkField(field, value string, valid bool) error {
	if hasKeyMaterial(value) {
		return fmt.Errorf("%s: %w", field, ErrKeyMaterial)
	}
	if !valid {
		return fmt.Errorf("%s: invalid value", field)
	}
	return nil
}

// newAsset copies the whitelisted fields of an observation after checking them.
func newAsset(o Observation) (asset, error) {
	s := o.State
	checks := []error{
		checkField("source", string(o.Source), o.Source == SourceProbe || o.Source == SourceInspect),
		checkField("host", s.HostID, hostPattern.MatchString(s.HostID)),
		checkField("service", s.Service, servicePattern.MatchString(s.Service)),
		checkField("service version", s.Version, printable(s.Version, 512)),
	}
	for _, list := range [][]string{s.Algorithms, s.SupportedAlgorithms} {
		for _, algorithm := range list {
			valid := algorithmPattern.MatchString(algorithm)
			if value, ok := strings.CutPrefix(algorithm, level.WGPSK+":"); ok {
				// Never let a preshared key travel in place of its presence.
				valid = value == "present" || value == "absent"
			}
			checks = append(checks, checkField("algorithm", algorithm, valid))
		}
	}
	for _, fp := range s.PublicFingerprints {
		checks = append(checks, checkField("public fingerprint", fp, fingerprintPattern.MatchString(fp)))
	}
	// Report key material even if an earlier field is merely malformed.
	for _, err := range checks {
		if errors.Is(err, ErrKeyMaterial) {
			return asset{}, err
		}
	}
	if err := errors.Join(checks...); err != nil {
		return asset{}, err
	}
	return asset{source: o.Source, state: inventory.State{
		HostID:              s.HostID,
		Service:             s.Service,
		Version:             s.Version,
		Algorithms:          unique(s.Algorithms),
		SupportedAlgorithms: unique(s.SupportedAlgorithms),
		PublicFingerprints:  sorted(s.PublicFingerprints),
	}}, nil
}

// unique removes duplicates and keeps the preference order. It never returns nil.
func unique(list []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, s := range list {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func sorted(list []string) []string {
	out := unique(list)
	slices.Sort(out)
	return out
}

func (a asset) name() string { return a.state.HostID + "/" + a.state.Service }

// Errors returns the targets and services that could not be scanned.
func (r *Report) Errors() []ScanError { return slices.Clone(r.errors) }

func (r *Report) errorList() []ScanError { return append([]ScanError{}, r.errors...) }

func writeDocument(w io.Writer, doc any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	return nil
}
