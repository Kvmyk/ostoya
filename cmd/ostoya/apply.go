package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/apply"
	"github.com/Kvmyk/ostoya/internal/core/audit"
	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/report"
	"github.com/Kvmyk/ostoya/internal/core/signing"
	"github.com/Kvmyk/ostoya/internal/core/transport"
)

const applyUsage = `Usage:
  ostoya crypto apply [flags]

Plan the changes like "ostoya crypto plan", print them as a unified diff and
deploy them as one transaction. For each host: back up the managed file, arm
the dead man's switch, write, validate, reload, then check the host over a
new connection while the first one stays open. The canary host goes first
and alone. Any failure rolls back every host. The changes stay armed: run
"ostoya confirm <apply-id>" before the deadline, or every host restores its
backup by itself.

Flags:
  --profile file             Signed crypto profile. Required.
  --host user@host[:port]    Host to change, logged in as a dedicated user
                             (not root) whose sudo rights allow only the
                             ostoya-apply helper. Repeatable. Required.
                             --inspect is a synonym.
  --identity file            SSH private key. Required.
  --known-hosts file         Known hosts file. Required.
  --audit-log file           Audit log. Required.
  --audit-key file           Key that signs the audit log. Required.
  --audit-head file          Head checkpoint of the audit log (default: next to
                             the log).
  --allow-downgrade          Allow a profile weaker than the accepted one. You
                             must type name@version on a terminal.
  --canary host[:port]       Host that goes first and alone (default: the
                             first --host).
  --rollback-after duration  Delay of the dead man's switch, whole seconds
                             from 10s to 1h (default 5m).
  --yes                      Apply without asking on the terminal.
  --tls-address [host=]address[:port]
                             Where the nginx and Caddy health checks connect
                             (default: the host on port 443). Without "host="
                             it applies to every host. Repeatable.
  --server-name [host=]name  TLS server name of the health checks (default:
                             the host name). Repeatable.
  --timeout duration         Time limit per host and per step (default 30s).

Exit status: 0 applied and armed, 1 failed with no host changed (or a file or
the audit log failed), 2 usage error, 3 the profile was rejected, 4 a service
cannot reach the minimum level, 5 failed and rolled back automatically, 6
failed and the rollback is left to the timer on the host.
`

const (
	exitRolledBack   = 5
	exitTimerPending = 6
)

type applyOptions struct {
	planOptions
	canary        string
	rollbackAfter time.Duration
	yes           bool
	tlsAddress    map[string]string
	serverName    map[string]string
}

type applyDeps struct {
	planDeps
	// connect opens SSH connections with the given credentials.
	connect func(credentials) (transport.Connector, error)
	// plugins returns the deploying plugins by service.
	plugins func(transport.Connector, apply.Deployer, endpointFunc) map[string]apply.Plugin
}

func defaultApplyDeps() applyDeps {
	return applyDeps{planDeps: defaultPlanDeps(), connect: sshConnector, plugins: applyPlugins}
}

// endpointFlag parses repeatable "[host=]value" flags. The empty key holds
// the default for every host.
func endpointFlag(m map[string]string, check func(string) error) func(string) error {
	return func(s string) error {
		key, value, ok := strings.Cut(s, "=")
		if !ok {
			key, value = "", s
		}
		if err := check(value); err != nil {
			return err
		}
		if _, dup := m[key]; dup {
			return fmt.Errorf("%q given twice", s)
		}
		m[key] = value
		return nil
	}
}

func parseApply(args []string) (applyOptions, error) {
	o := applyOptions{tlsAddress: map[string]string{}, serverName: map[string]string{}}
	flags := flag.NewFlagSet("crypto apply", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&o.profile, "profile", "", "")
	inspectFlags(flags, &o.hosts, &o.creds, &o.timeout)
	flags.Func("host", "", func(s string) error {
		h, err := parseInspect(s)
		o.hosts = append(o.hosts, h)
		return err
	})
	flags.StringVar(&o.audit.Path, "audit-log", "", "")
	flags.StringVar(&o.audit.HeadPath, "audit-head", "", "")
	flags.StringVar(&o.auditKey, "audit-key", "", "")
	flags.BoolVar(&o.allowDowngrade, "allow-downgrade", false, "")
	flags.StringVar(&o.canary, "canary", "", "")
	flags.DurationVar(&o.rollbackAfter, "rollback-after", apply.DefaultRollbackAfter, "")
	flags.BoolVar(&o.yes, "yes", false, "")
	flags.Func("tls-address", "", endpointFlag(o.tlsAddress, func(v string) error {
		_, _, err := splitAddress(v, 443)
		return err
	}))
	flags.Func("server-name", "", endpointFlag(o.serverName, func(v string) error {
		if !hostNamePattern.MatchString(v) || strings.Contains(v, ":") {
			return fmt.Errorf("invalid server name %q", v)
		}
		return nil
	}))
	if err := flags.Parse(args); err != nil {
		return o, err
	}
	switch {
	case flags.NArg() > 0:
		return o, fmt.Errorf("unexpected argument %q", flags.Arg(0))
	case o.profile == "":
		return o, errors.New("--profile is required")
	case len(o.hosts) == 0:
		return o, errors.New("--host is required")
	case o.audit.Path == "" || o.auditKey == "":
		return o, errors.New("--audit-log and --audit-key are required")
	case o.rollbackAfter < apply.MinRollbackAfter || o.rollbackAfter > apply.MaxRollbackAfter || o.rollbackAfter%time.Second != 0:
		return o, errors.New("--rollback-after must be whole seconds from 10s to 1h")
	}
	ids := map[string]bool{}
	for _, h := range o.hosts {
		if ids[h.ID] {
			return o, fmt.Errorf("host %s given twice", h.ID)
		}
		ids[h.ID] = true
	}
	if o.canary != "" {
		host, port, err := splitAddress(o.canary, 22)
		if err != nil {
			return o, fmt.Errorf("--canary: %w", err)
		}
		if o.canary = join(host, port); !ids[o.canary] {
			return o, fmt.Errorf("--canary %s is not one of the hosts", o.canary)
		}
	}
	for _, m := range []map[string]string{o.tlsAddress, o.serverName} {
		for key := range m {
			if key != "" && !slices.ContainsFunc(o.hosts, func(h transport.Host) bool { return h.Address == key || h.ID == key }) {
				return o, fmt.Errorf("%q does not name a host", key)
			}
		}
	}
	return o, checkInspect(o.hosts, o.creds, o.timeout)
}

// endpoint returns the TLS health check endpoint of a host.
func (o applyOptions) endpoint(h transport.Host) (string, string) {
	pick := func(m map[string]string, def string) string {
		for _, key := range []string{h.ID, h.Address, ""} {
			if v, ok := m[key]; ok {
				return v
			}
		}
		return def
	}
	addr := pick(o.tlsAddress, join(h.Address, 443))
	if host, port, err := splitAddress(addr, 443); err == nil {
		addr = join(host, port)
	}
	return addr, pick(o.serverName, h.Address)
}

// runApply plans like runPlan and, only if every service planned cleanly,
// deploys the changes through the transaction engine.
func runApply(ctx context.Context, deps applyDeps, args []string, stdout, stderr io.Writer) int {
	o, err := parseApply(args)
	if errors.Is(err, flag.ErrHelp) {
		return write(stdout, applyUsage, 0)
	}
	if err != nil {
		return write(stderr, "ostoya: "+report.SanitizeMessage(err.Error())+"\n\n"+applyUsage, exitUsage)
	}
	verified, code := acceptProfile(ctx, deps.planDeps, o.planOptions, stderr)
	if code != 0 {
		return code
	}
	states, code := inspectHosts(ctx, deps.inspector, o.planOptions, stderr)
	if code != 0 {
		return write(stderr, "ostoya: nothing applied: not every host could be inspected\n", code)
	}
	result, err := deps.planner(ctx, verified, states)
	if err != nil {
		return failure(stderr, fmt.Errorf("plan: %w", err))
	}
	if _, err := stdout.Write(result.diff); err != nil {
		return failure(stderr, fmt.Errorf("write plan: %w", err))
	}
	for _, m := range result.notes {
		code = write(stderr, "ostoya: "+report.SanitizeMessage(m)+"\n", code)
	}
	for _, m := range result.failures {
		code = write(stderr, "ostoya: "+report.SanitizeMessage(m)+"\n", exitFailure)
	}
	if code == 0 {
		for _, m := range result.unreachable {
			code = write(stderr, "ostoya: cannot reach the minimum level: "+report.SanitizeMessage(m)+"\n", exitUnreachable)
		}
	}
	if code != 0 {
		return write(stderr, "ostoya: nothing applied: every service must plan cleanly\n", code)
	}

	conn, err := deps.connect(o.creds)
	if err != nil {
		return failure(stderr, err)
	}
	engine := &apply.Engine{Conn: conn, RollbackAfter: o.rollbackAfter, StepTimeout: o.timeout}
	targets, err := applyTargets(o, result.changes, deps.plugins(conn, engine, o.endpoint))
	if err != nil {
		return failure(stderr, err)
	}
	if len(targets) == 0 {
		return write(stderr, "ostoya: nothing to apply\n", 0)
	}
	canary := o.canary
	if canary == "" {
		canary = targets[0].Host.ID
	}
	if !slices.ContainsFunc(targets, func(t apply.Target) bool { return t.Host.ID == canary }) {
		return write(stderr, "ostoya: the canary "+canary+" has nothing to change; choose another with --canary\n", exitUsage)
	}
	if !o.yes {
		prompt := fmt.Sprintf("Apply the changes above to %d host(s), canary %s first? Type yes: ", len(targets), canary)
		answer, err := deps.confirm(prompt)
		if err != nil {
			return failure(stderr, fmt.Errorf("not confirmed: %w (use --yes to skip the question)", err))
		}
		if strings.TrimSpace(answer) != "yes" {
			return write(stderr, "ostoya: not confirmed; nothing applied\n", exitFailure)
		}
	}

	key, err := signing.LoadKeyFile(o.auditKey)
	if err != nil {
		return failure(stderr, fmt.Errorf("load audit key: %w", err))
	}
	w, err := audit.Open(ctx, o.audit.Path, key, audit.Options{HeadPath: o.audit.HeadPath})
	if err != nil {
		return failure(stderr, err)
	}
	engine.Audit = w
	res, err := engine.Apply(ctx, targets, canary)
	if cerr := w.Close(); cerr != nil && err == nil {
		err = fmt.Errorf("close audit log: %w", cerr)
	}
	return reportResult(stdout, stderr, "apply", res, err)
}

// applyTargets groups the deployable changes by host, in the order of the
// --host flags. Changes without a managed file (WireGuard) are reported, not
// deployed.
func applyTargets(o applyOptions, changes []plan.Change, byService map[string]apply.Plugin) ([]apply.Target, error) {
	var targets []apply.Target
	for _, h := range o.hosts {
		t := apply.Target{Host: h}
		for _, c := range changes {
			if c.HostID != h.ID || c.Path == "" || (c.Exists && bytes.Equal(c.Before, c.After)) {
				continue
			}
			p, ok := byService[c.Service]
			if !ok {
				return nil, fmt.Errorf("%s %s: no plugin deploys this service", h.ID, c.Service)
			}
			t.Units = append(t.Units, apply.Unit{Change: c, Plugin: p})
		}
		if len(t.Units) > 0 {
			targets = append(targets, t)
		}
	}
	return targets, nil
}

// reportResult prints the outcome of a transaction and returns the exit
// status.
func reportResult(stdout, stderr io.Writer, what string, res apply.Result, err error) int {
	say := func(s string, code int) int { return write(stderr, "ostoya: "+report.SanitizeMessage(s)+"\n", code) }
	deadline := ""
	if !res.Deadline.IsZero() {
		deadline = res.Deadline.UTC().Format(time.RFC3339)
	}
	switch {
	case err == nil && res.Outcome == apply.OutcomeArmed:
		code := write(stdout, "apply-id: "+res.ID.String()+"\n", 0)
		return say(fmt.Sprintf("%d change(s) applied and armed. Run \"ostoya confirm %s\" before %s, or every host rolls back.", len(res.Applied), res.ID, deadline), code)
	case err == nil:
		return say(fmt.Sprintf("%s %s: %s", what, res.ID, res.Outcome), 0)
	case errors.Is(err, apply.ErrTimerPending):
		code := say(fmt.Sprintf("%s %s failed: %v", what, res.ID, err), exitTimerPending)
		return say(fmt.Sprintf("not rolled back yet: %s; the timer on each host restores its backup at %s (check with \"ostoya rollback %s\")",
			strings.Join(res.Pending, ", "), orUnknown(deadline), res.ID), code)
	case errors.Is(err, apply.ErrRolledBack):
		return say(fmt.Sprintf("%s %s failed and every host was rolled back: %v", what, res.ID, err), exitRolledBack)
	case res.ID != "":
		return say(fmt.Sprintf("%s %s failed: %v", what, res.ID, err), exitFailure)
	default:
		return failure(stderr, err)
	}
}

func orUnknown(s string) string {
	if s == "" {
		return "its deadline"
	}
	return s
}
