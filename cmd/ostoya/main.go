// Command ostoya is the command line interface of ostoya.
//
// At the current stage the help, version, crypto scan, crypto plan, crypto
// apply, confirm and rollback commands exist.
package main

import (
	"context"
	"io"
	"os"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `ostoya: adaptive cryptographic and attack defense (in development, not usable yet).

Usage:
  ostoya help       Show this help.
  ostoya version    Print the version.
  ostoya crypto scan [flags]
                    Classify the cryptography of services and write a report.
                    See "ostoya crypto scan --help".
  ostoya crypto plan [flags]
                    Print the changes that bring hosts to a signed crypto
                    profile. See "ostoya crypto plan --help".
  ostoya crypto apply [flags]
                    Deploy the planned changes as one transaction with
                    backup, dead man's switch, health check and rollback.
                    See "ostoya crypto apply --help".
  ostoya confirm <apply-id> [flags]
                    Make an armed apply permanent.
  ostoya rollback <apply-id> [flags]
                    Restore the backups of an apply.
                    See "ostoya confirm --help".
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes the command line and returns the process exit code:
// 0 on success, 1 if output cannot be written, 2 on a usage error.
func run(args []string, stdout, stderr io.Writer) int {
	return runWith(context.Background(), defaultDeps(), args, stdout, stderr)
}

// runWith is run with replaceable dependencies of the scan command. Tests of
// the plan command call runPlan.
func runWith(ctx context.Context, deps scanDeps, args []string, stdout, stderr io.Writer) int {
	if len(args) >= 2 && args[0] == "crypto" && args[1] == "scan" {
		return runScan(ctx, deps, args[2:], stdout, stderr)
	}
	if len(args) >= 2 && args[0] == "crypto" && args[1] == "plan" {
		return runPlan(ctx, defaultPlanDeps(), args[2:], stdout, stderr)
	}
	if len(args) >= 2 && args[0] == "crypto" && args[1] == "apply" {
		return runApply(ctx, defaultApplyDeps(), args[2:], stdout, stderr)
	}
	if len(args) >= 1 && (args[0] == "confirm" || args[0] == "rollback") {
		return runTx(ctx, defaultApplyDeps(), args[0], args[1:], stdout, stderr)
	}
	if len(args) == 1 {
		switch args[0] {
		case "help", "-h", "--help":
			return write(stdout, usage, 0)
		case "version", "--version":
			return write(stdout, "ostoya "+version+"\n", 0)
		}
	}
	return write(stderr, usage, 2)
}

// write sends s to w and returns code, or 1 if the write fails.
func write(w io.Writer, s string, code int) int {
	if _, err := io.WriteString(w, s); err != nil {
		return 1
	}
	return code
}
