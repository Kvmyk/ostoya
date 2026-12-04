package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/core/report"
	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/level"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/caddy"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/nginx"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/sshd"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/wireguard"
)

// cryptoPlugins returns every crypto plugin. Plan needs no connector.
func cryptoPlugins(conn transport.Connector) []plugins.Plugin {
	return []plugins.Plugin{sshd.New(conn), nginx.New(conn), caddy.New(conn), wireguard.New(conn)}
}

// planChanges asks the plugin of every inspected service for its changes,
// checks each answer against the level table and renders the diffs. A service
// that fails does not hide the others.
func planChanges(ctx context.Context, verified policy.Verified, states []inventory.State) (planResult, error) {
	var result planResult
	table, err := level.Default()
	if err != nil {
		return result, err
	}
	byName := map[string]plugins.Plugin{}
	for _, p := range cryptoPlugins(nil) {
		byName[p.Name()] = p
	}
	var diffs bytes.Buffer
	for _, s := range states {
		name := s.HostID + " " + s.Service
		fail := func(err error) {
			result.failures = append(result.failures, name+": "+err.Error())
		}
		p, ok := byName[s.Service]
		if !ok {
			fail(errors.New("no plugin plans this service"))
			continue
		}
		profile := verified.Profile()
		changes, err := p.Plan(ctx, s, profile)
		if errors.Is(err, plugins.ErrCannotReachLevel) {
			result.unreachable = append(result.unreachable, name+": "+err.Error())
			continue
		}
		if err != nil {
			fail(err)
			continue
		}
		if err := checkProjection(table, s, profile.Spec.MinimumLevel, changes); err != nil {
			fail(fmt.Errorf("plan withheld: %w", err))
			continue
		}
		if len(changes) == 0 {
			result.notes = append(result.notes, name+": no change needed")
		}
		for _, c := range changes {
			diff, err := hostDiff(c)
			if err != nil {
				fail(fmt.Errorf("plan withheld: %w", err))
				continue
			}
			diffs.WriteString(diff)
			result.changes = append(result.changes, c)
			for _, a := range c.PendingActions {
				result.notes = append(result.notes, fmt.Sprintf("%s: pending %s: %s", name, a.Kind, a.Detail))
			}
		}
	}
	result.diff = diffs.Bytes()
	return result, nil
}

// hostDiff renders the change as a unified diff whose labels name the host.
// It refuses text that could drive a terminal or carry key material.
func hostDiff(c plan.Change) (string, error) {
	if c.Path == "" {
		return "", nil
	}
	from := "a/" + c.HostID + c.Path
	if !c.Exists {
		from = "/dev/null"
	}
	diff := plan.Unified(from, "b/"+c.HostID+c.Path, c.Before, c.After)
	for _, line := range strings.Split(diff, "\n") {
		if report.SanitizeMessage(line) != line {
			return "", errors.New("the diff holds text that is not safe to print")
		}
	}
	return diff, nil
}

// managedPaths is the only file each service may change. WireGuard has none.
var managedPaths = map[string]string{
	sshd.Name:      sshd.ManagedPath,
	nginx.Name:     nginx.ManagedPath,
	caddy.Name:     caddy.ManagedPath,
	wireguard.Name: "",
}

// pendingCategories names, per service, the actions a change may leave open
// and the inventory category each one covers.
var pendingCategories = map[string]map[plan.ActionKind]string{
	sshd.Name:      {plan.ActionSSHHostKey: level.SSHHostKey},
	nginx.Name:     {plan.ActionCertificate: level.CertKey},
	caddy.Name:     {plan.ActionCertificate: level.CertKey},
	wireguard.Name: {plan.ActionWireGuardPSK: level.WGPSK},
}

// checkProjection does not trust the plugin: it reads the planned file itself,
// classifies the resulting configuration with the level table and requires
// that it reaches the minimum level and lowers nothing. Without a change the
// inspected state itself must reach the minimum.
func checkProjection(t level.Table, s inventory.State, minimum int, changes []plan.Change) error {
	current, err := t.Classify(s)
	if err != nil && !errors.Is(err, level.ErrNotAssessed) {
		return err
	}
	projected := s
	switch len(changes) {
	case 0:
	case 1:
		if projected.Algorithms, err = project(s, changes[0]); err != nil {
			return err
		}
	default:
		return errors.New("more than one change for a service")
	}
	result, err := t.Classify(projected)
	switch {
	case err != nil:
		return fmt.Errorf("the result cannot be assessed: %w", err)
	case minimum < 1 || result.Level < minimum:
		return fmt.Errorf("the result is level %d, the profile requires %d", result.Level, minimum)
	case result.Level < current.Level:
		return fmt.Errorf("the result lowers the level from %d to %d", current.Level, result.Level)
	case current.Assessed && result.WeakestAccepted < current.WeakestAccepted:
		return fmt.Errorf("the result accepts level %d, now the weakest is %d", result.WeakestAccepted, current.WeakestAccepted)
	}
	return nil
}

// project returns the algorithms of s once c is in effect. Categories covered
// by a pending action are left out, except the WireGuard preshared key, which
// the action adds.
func project(s inventory.State, c plan.Change) ([]string, error) {
	path, known := managedPaths[s.Service]
	if !known || c.HostID != s.HostID || c.Service != s.Service || c.Path != path {
		return nil, errors.New("the change does not belong to the inspected service")
	}
	var added []string
	replaced := map[string]bool{}
	for _, a := range c.PendingActions {
		category, ok := pendingCategories[s.Service][a.Kind]
		if !ok {
			return nil, fmt.Errorf("unexpected pending action %q", a.Kind)
		}
		replaced[category] = true
		if a.Kind == plan.ActionWireGuardPSK {
			added = append(added, level.WGPSK+":present")
		}
	}
	if path != "" {
		lists, err := parsePlanned(s.Service, c.After)
		if err != nil {
			return nil, err
		}
		for category, names := range lists {
			replaced[category] = true
			for _, n := range names {
				added = append(added, category+":"+n)
			}
		}
	}
	for _, a := range s.Algorithms {
		if category, _, _ := strings.Cut(a, ":"); !replaced[category] {
			added = append(added, a)
		}
	}
	return added, nil
}

// directive describes one line of a planned file.
type directive struct {
	category, separator string
	// names translates the spelling of the file into inventory names.
	// Spellings that are not listed are kept, and the level table judges them.
	names map[string][]string
}

var directives = map[string]map[string]directive{
	sshd.Name: {"KexAlgorithms": {category: level.SSHKex, separator: ","}},
	nginx.Name: {
		"ssl_protocols": {category: level.TLSProto, separator: " "},
		"ssl_ecdh_curve": {category: level.TLSGroup, separator: ":", names: map[string][]string{
			"prime256v1": {"CurveP256"}, "secp384r1": {"CurveP384"}, "secp521r1": {"CurveP521"},
		}},
	},
	caddy.Name: {
		// "protocols <min>": the range ends at TLS 1.3.
		"protocols": {category: level.TLSProto, separator: " ", names: map[string][]string{
			"tls1.2": {"TLSv1.2", "TLSv1.3"}, "tls1.3": {"TLSv1.3"},
		}},
		"curves": {category: level.TLSGroup, separator: " ", names: map[string][]string{
			"x25519mlkem768": {"X25519MLKEM768"}, "x25519": {"X25519"},
			"secp256r1": {"CurveP256"}, "secp384r1": {"CurveP384"}, "secp521r1": {"CurveP521"},
		}},
	},
}

// parsePlanned reads the lists of a planned file. Every directive of the
// service must appear exactly once, and nothing else but comments.
func parsePlanned(service string, content []byte) (map[string][]string, error) {
	lists := map[string][]string{}
	for _, line := range strings.Split(string(content), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		keyword, value, _ := strings.Cut(strings.TrimSuffix(line, ";"), " ")
		d, ok := directives[service][keyword]
		if !ok || value == "" || lists[d.category] != nil {
			return nil, errors.New("the planned file holds an unexpected line")
		}
		for _, token := range strings.Split(value, d.separator) {
			names, listed := d.names[token]
			if !listed {
				names = []string{token}
			}
			lists[d.category] = append(lists[d.category], slices.Clone(names)...)
		}
	}
	if len(lists) == 0 || len(lists) != len(directives[service]) {
		return nil, errors.New("the planned file lacks a list")
	}
	return lists, nil
}
