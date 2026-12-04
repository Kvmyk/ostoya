package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/apply"
	"github.com/Kvmyk/ostoya/internal/core/audit"
	"github.com/Kvmyk/ostoya/internal/core/report"
	"github.com/Kvmyk/ostoya/internal/core/signing"
)

const confirmUsage = `Usage:
  ostoya confirm <apply-id> [flags]
  ostoya rollback <apply-id> [flags]

confirm makes an armed apply permanent. Over a new connection to every host
it checks that each change is still live with the recorded checksum, then
disarms the dead man's switch. If any host fails, every change of the apply
is rolled back.

rollback restores the backup of every change of the apply, each host over a
new connection.

The hosts and changes come from the signed audit log, never from another
file.

Flags:
  --identity file      SSH private key. Required.
  --known-hosts file   Known hosts file. Required.
  --audit-log file     Audit log that recorded the apply. Required.
  --audit-key file     Key that signs the audit log. Required.
  --audit-head file    Head checkpoint of the audit log (default: next to the
                       log).
  --timeout duration   Time limit per host and per step (default 30s).

Exit status: 0 done, 1 failed (or the apply is not in a state that allows the
command), 2 usage error, 5 confirm failed and every host was rolled back, 6
the rollback is left to the timer on a host that cannot be reached.
`

type txOptions struct {
	id       apply.ID
	creds    credentials
	auditLog string
	auditHd  string
	auditKey string
	timeout  time.Duration
}

func parseTx(name string, args []string) (txOptions, error) {
	var o txOptions
	// The id may come before or after the flags.
	var id string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		id, args = args[0], args[1:]
	}
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&o.creds.IdentityFile, "identity", "", "")
	flags.StringVar(&o.creds.KnownHostsFile, "known-hosts", "", "")
	flags.StringVar(&o.auditLog, "audit-log", "", "")
	flags.StringVar(&o.auditHd, "audit-head", "", "")
	flags.StringVar(&o.auditKey, "audit-key", "", "")
	flags.DurationVar(&o.timeout, "timeout", 30*time.Second, "")
	if err := flags.Parse(args); err != nil {
		return o, err
	}
	if id == "" && flags.NArg() > 0 {
		id = flags.Arg(0)
	} else if flags.NArg() > 0 {
		return o, fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if id == "" || flags.NArg() > 1 {
		return o, errors.New("give exactly one apply id")
	}
	parsed, err := apply.ParseID(id)
	if err != nil {
		return o, errors.New("the apply id is 32 lowercase hex characters")
	}
	o.id = parsed
	switch {
	case o.creds.IdentityFile == "" || o.creds.KnownHostsFile == "":
		return o, errors.New("--identity and --known-hosts are required")
	case o.auditLog == "" || o.auditKey == "":
		return o, errors.New("--audit-log and --audit-key are required")
	case o.timeout <= 0:
		return o, errors.New("--timeout must be positive")
	}
	if o.auditHd == "" {
		o.auditHd = audit.HeadPathFor(filepath.Clean(o.auditLog))
	}
	return o, nil
}

// runTx runs "confirm" or "rollback" on a recorded apply.
func runTx(ctx context.Context, deps applyDeps, name string, args []string, stdout, stderr io.Writer) int {
	o, err := parseTx(name, args)
	if errors.Is(err, flag.ErrHelp) {
		return write(stdout, confirmUsage, 0)
	}
	if err != nil {
		return write(stderr, "ostoya: "+report.SanitizeMessage(err.Error())+"\n\n"+confirmUsage, exitUsage)
	}
	key, err := signing.LoadKeyFile(o.auditKey)
	if err != nil {
		return failure(stderr, fmt.Errorf("load audit key: %w", err))
	}
	rec, err := apply.Load(ctx, o.auditLog, o.auditHd, []signing.PublicKey{key.Public()}, o.id)
	if err != nil {
		return failure(stderr, err)
	}
	conn, err := deps.connect(o.creds)
	if err != nil {
		return failure(stderr, err)
	}
	w, err := audit.Open(ctx, o.auditLog, key, audit.Options{HeadPath: o.auditHd})
	if err != nil {
		return failure(stderr, err)
	}
	engine := &apply.Engine{Conn: conn, Audit: w, StepTimeout: o.timeout}
	var res apply.Result
	if name == "confirm" {
		res, err = engine.Confirm(ctx, rec)
	} else {
		res, err = engine.Rollback(ctx, rec)
	}
	if cerr := w.Close(); cerr != nil && err == nil {
		err = fmt.Errorf("close audit log: %w", cerr)
	}
	if name == "rollback" && errors.Is(err, apply.ErrTimerPending) {
		code := write(stderr, "ostoya: rollback "+o.id.String()+": "+report.SanitizeMessage(err.Error())+"\n", exitTimerPending)
		return write(stderr, "ostoya: the timer on each unreachable host restores its backup at its deadline\n", code)
	}
	return reportResult(stdout, stderr, name, res, err)
}
