package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/term"

	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/core/report"
	"github.com/Kvmyk/ostoya/internal/core/signing"
	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
)

const planUsage = `Usage:
  ostoya crypto plan [flags]

Compare hosts with a signed crypto profile and print the changes as a unified
diff. Pending actions and problems go to standard error. Nothing on the hosts
is changed.

Flags:
  --profile file             Signed crypto profile. Required.
  --inspect user@host[:port] Inspect a host over SSH as a dedicated,
                             unprivileged user (not root). Repeatable.
                             Required.
  --identity file            SSH private key used by --inspect. Required.
  --known-hosts file         Known hosts file used by --inspect. Required.
  --audit-log file           Audit log that records accepted profiles. Required.
  --audit-key file           Key that signs the audit log. Required.
  --audit-head file          Head checkpoint of the audit log (default: next to
                             the log).
  --allow-downgrade          Allow a profile weaker than the accepted one. You
                             must type name@version on a terminal.
  --timeout duration         Time limit per host (default 30s).

Exit status: 0 planned, 1 a file, the audit log or a host failed, 2 usage error,
3 the profile was rejected or a downgrade was not confirmed, 4 a service cannot
reach the minimum level of the profile.
`

const (
	exitFailure     = 1
	exitUsage       = 2
	exitRejected    = 3
	exitUnreachable = 4
)

// maxProfileFile is above the envelope limit of the policy package, so that
// an oversized file is refused there and never read whole.
const maxProfileFile = 2 << 20

// planResult is the outcome of planning.
type planResult struct {
	// diff is the unified diff of the planned changes.
	diff []byte
	// notes are pending actions and other remarks.
	notes []string
	// unreachable names each service that cannot reach the minimum level of
	// the profile, with the reason.
	unreachable []string
	// failures names each service that could not be planned.
	failures []string
	// changes are the planned changes whose diffs are in diff. "crypto
	// apply" deploys them.
	changes []plan.Change
}

// plannerFunc turns inspected states into planned changes for an accepted
// profile.
type plannerFunc func(context.Context, policy.Verified, []inventory.State) (planResult, error)

type planDeps struct {
	// verifier returns the trusted maintainer keys. Production uses only the
	// keys embedded in the binary: no flag, file or variable can add one.
	verifier func() (*signing.Verifier, error)
	// confirm asks the operator to confirm a downgrade.
	confirm   func(prompt string) (string, error)
	inspector inspector
	planner   plannerFunc
}

func defaultPlanDeps() planDeps {
	return planDeps{
		verifier:  policy.DefaultVerifier,
		confirm:   ttyConfirm(os.Stdin, os.Stderr),
		inspector: defaultDeps().inspector,
		planner:   planChanges,
	}
}

// ttyConfirm prompts on out and reads one line from in. Both must be
// terminals, so that a script or a pipe cannot confirm a downgrade and the
// operator sees what they confirm.
func ttyConfirm(in, out *os.File) func(string) (string, error) {
	return func(prompt string) (string, error) {
		if !isTerminal(in) || !isTerminal(out) {
			return "", errors.New("confirmation needs an interactive terminal")
		}
		if _, err := io.WriteString(out, prompt); err != nil {
			return "", fmt.Errorf("write prompt: %w", err)
		}
		line, err := bufio.NewReader(io.LimitReader(in, 256)).ReadString('\n')
		if err != nil {
			return "", fmt.Errorf("read confirmation: %w", err)
		}
		return line, nil
	}
}

func isTerminal(f *os.File) bool {
	raw, err := f.SyscallConn()
	if err != nil {
		return false
	}
	terminal := false
	err = raw.Control(func(fd uintptr) { terminal = term.IsTerminal(int(fd)) })
	return err == nil && terminal
}

type planOptions struct {
	profile        string
	hosts          []transport.Host
	creds          credentials
	audit          policy.AuditLog
	auditKey       string
	allowDowngrade bool
	timeout        time.Duration
}

func parsePlan(args []string) (planOptions, error) {
	var o planOptions
	flags := flag.NewFlagSet("crypto plan", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&o.profile, "profile", "", "")
	inspectFlags(flags, &o.hosts, &o.creds, &o.timeout)
	flags.StringVar(&o.audit.Path, "audit-log", "", "")
	flags.StringVar(&o.audit.HeadPath, "audit-head", "", "")
	flags.StringVar(&o.auditKey, "audit-key", "", "")
	flags.BoolVar(&o.allowDowngrade, "allow-downgrade", false, "")
	if err := flags.Parse(args); err != nil {
		return o, err
	}
	switch {
	case flags.NArg() > 0:
		return o, fmt.Errorf("unexpected argument %q", flags.Arg(0))
	case o.profile == "":
		return o, errors.New("--profile is required")
	case len(o.hosts) == 0:
		return o, errors.New("--inspect is required")
	case o.audit.Path == "" || o.auditKey == "":
		return o, errors.New("--audit-log and --audit-key are required")
	}
	return o, checkInspect(o.hosts, o.creds, o.timeout)
}

// runPlan verifies the profile, records it as accepted and only then contacts
// the hosts.
func runPlan(ctx context.Context, deps planDeps, args []string, stdout, stderr io.Writer) int {
	o, err := parsePlan(args)
	if errors.Is(err, flag.ErrHelp) {
		return write(stdout, planUsage, 0)
	}
	if err != nil {
		return write(stderr, "ostoya: "+report.SanitizeMessage(err.Error())+"\n\n"+planUsage, exitUsage)
	}
	verified, code := acceptProfile(ctx, deps, o, stderr)
	if code != 0 {
		return code
	}
	states, code := inspectHosts(ctx, deps.inspector, o, stderr)
	result, err := deps.planner(ctx, verified, states)
	if err != nil {
		return failure(stderr, fmt.Errorf("plan: %w", err))
	}
	if _, err := stdout.Write(result.diff); err != nil {
		return failure(stderr, fmt.Errorf("write plan: %w", err))
	}
	say := func(prefix string, messages []string, status int) {
		for _, m := range messages {
			// A failure (1) wins over an unreachable level (4).
			if status != 0 && (code == 0 || status == exitFailure) {
				code = status
			}
			code = write(stderr, "ostoya: "+prefix+report.SanitizeMessage(m)+"\n", code)
		}
	}
	say("", result.notes, 0)
	say("", result.failures, exitFailure)
	say("cannot reach the minimum level: ", result.unreachable, exitUnreachable)
	return code
}

// acceptProfile returns the verified and accepted profile, or a non-zero exit
// status after explaining the refusal.
func acceptProfile(ctx context.Context, deps planDeps, o planOptions, stderr io.Writer) (policy.Verified, int) {
	var none policy.Verified
	rejected := func(err error) (policy.Verified, int) {
		return none, write(stderr, "ostoya: profile rejected: "+report.SanitizeMessage(err.Error())+"\n", exitRejected)
	}
	verifier, err := deps.verifier()
	if err != nil {
		return rejected(err)
	}
	data, err := readLimited(o.profile, maxProfileFile)
	if err != nil {
		return none, failure(stderr, fmt.Errorf("read profile: %w", err))
	}
	verified, err := policy.Load(data, verifier)
	if err != nil {
		return rejected(err)
	}
	log := o.audit
	log.Key, err = signing.LoadKeyFile(o.auditKey)
	if err != nil {
		return none, failure(stderr, fmt.Errorf("load audit key: %w", err))
	}
	decision, err := policy.Accept(ctx, verified, log, policy.AcceptOptions{
		AllowDowngrade: o.allowDowngrade,
		Confirm:        deps.confirm,
	})
	switch {
	case err == nil:
		return verified, 0
	// Audit errors come first: they may also wrap ErrInvalid.
	case errors.Is(err, policy.ErrAuditUnverified), errors.Is(err, policy.ErrAuditWrite):
		return none, failure(stderr, err)
	case errors.Is(err, policy.ErrNotConfirmed):
		return rejected(err)
	case errors.Is(err, policy.ErrDowngrade):
		_, code := rejected(fmt.Errorf("%w; see --allow-downgrade", policy.ErrDowngrade))
		for _, v := range decision.Violations {
			code = write(stderr, "  - "+report.SanitizeMessage(v)+"\n", code)
		}
		return none, code
	case errors.Is(err, policy.ErrInvalid), errors.Is(err, policy.ErrSignature), errors.Is(err, policy.ErrNoTrustedKeys):
		return rejected(err)
	default:
		return none, failure(stderr, err)
	}
}

// readLimited reads at most limit bytes of a file.
func readLimited(path string, limit int64) (data []byte, err error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	return io.ReadAll(io.LimitReader(f, limit))
}

// inspectHosts inspects every host, each with its own time limit. The status
// is non-zero if any host could not be inspected completely.
func inspectHosts(ctx context.Context, i inspector, o planOptions, stderr io.Writer) ([]inventory.State, int) {
	observations, failures := collect(ctx, scanDeps{inspector: i},
		scanOptions{hosts: o.hosts, creds: o.creds, timeout: o.timeout})
	states := make([]inventory.State, 0, len(observations))
	for _, ob := range observations {
		states = append(states, ob.State)
	}
	code := 0
	for _, e := range failures {
		code = write(stderr, "ostoya: "+report.SanitizeMessage(e.Target+": "+e.Message)+"\n", exitFailure)
	}
	return states, code
}
