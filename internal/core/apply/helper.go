package apply

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/transport"
)

// HelperPath is the root helper on the target host (docs/adr/0010). sudo
// allows the deploying account to run only this program as root.
const HelperPath = "/usr/local/libexec/ostoya-apply"

// Services the helper deploys.
const (
	ServiceSSHD  = "sshd"
	ServiceNginx = "nginx"
	ServiceCaddy = "caddy"
)

// managedPaths are fixed inside the helper too and never passed to it. They
// match the ManagedPath constants of the crypto plugins; a test in
// cmd/ostoya checks that.
var managedPaths = map[string]string{
	ServiceSSHD:  "/etc/ssh/sshd_config.d/50-ostoya.conf",
	ServiceNginx: "/etc/nginx/ostoya/tls.conf",
	ServiceCaddy: "/etc/caddy/ostoya/tls.caddy",
}

// ManagedPath returns the managed file of a service the helper deploys.
func ManagedPath(service string) (string, bool) {
	p, ok := managedPaths[service]
	return p, ok
}

// Helper verbs, in the order of a deployment.
const (
	VerbBackup   = "backup"
	VerbArm      = "arm"
	VerbStage    = "stage"
	VerbValidate = "validate"
	VerbReload   = "reload"
	VerbConfirm  = "confirm"
	VerbRollback = "rollback"
	VerbStatus   = "status"
)

// Helper exit codes.
const (
	HelperOK       = 0
	HelperOther    = 1
	HelperUsage    = 2
	HelperRestored = 3 // validate or reload failed; the helper restored the backup
	HelperLocked   = 4 // locked or another transaction pending
	HelperMismatch = 5 // state or SHA-256 mismatch
	HelperExpired  = 6 // the deadline passed; the timer rolled back
)

// Helper states reported in Status.State.
const (
	StateBackedUp   = "backed-up"
	StateArmed      = "armed"
	StateStaged     = "staged"
	StateValidated  = "validated"
	StateReloaded   = "reloaded"
	StateConfirmed  = "confirmed"
	StateRolledBack = "rolled-back"
	StateFailed     = "failed"
)

// Rollback timer limits in the helper.
const (
	DefaultRollbackAfter = 300 * time.Second
	MinRollbackAfter     = 10 * time.Second
	MaxRollbackAfter     = 3600 * time.Second
)

// maxHelperOutput bounds the one JSON line a verb prints.
const maxHelperOutput = 4 << 10

var (
	// ErrHelperOutput reports helper output that is not one valid status
	// line. The output itself is never quoted.
	ErrHelperOutput = errors.New("apply: helper output is not a valid status line")
	// ErrUnreachable reports that a helper command did not complete, so its
	// outcome on the host is unknown.
	ErrUnreachable = errors.New("apply: host unreachable")
)

// Status is the line every helper verb prints. It never holds file content
// or output of the services.
type Status struct {
	TX           string `json:"tx"`
	Service      string `json:"service"`
	State        string `json:"state"`
	Deadline     string `json:"deadline"`
	Timer        string `json:"timer"`
	BackupSHA256 string `json:"backup_sha256"`
	Existed      bool   `json:"existed"`
	StagedSHA256 string `json:"staged_sha256"`
	Code         string `json:"code"`
}

// HelperError is a non-zero helper exit. It carries only the verb, the exit
// code and the helper's short fixed code, never its standard error.
type HelperError struct {
	Verb string
	Exit int
	Code string
}

func (e *HelperError) Error() string {
	msg := fmt.Sprintf("helper %s: exit %d", e.Verb, e.Exit)
	switch e.Exit {
	case transport.ExitNotFound, 126:
		msg += " (helper not installed at " + HelperPath + ")"
	case HelperOther:
		msg += " (helper error, or sudo does not allow " + HelperPath + ")"
	case HelperRestored:
		msg += " (the service refused the change; the helper restored the backup)"
	case HelperLocked:
		msg += " (another apply is pending on the host)"
	case HelperMismatch:
		msg += " (state or checksum mismatch)"
	case HelperExpired:
		msg += " (the deadline passed; the host timer rolled back)"
	}
	if e.Code != "" {
		msg += ": " + e.Code
	}
	return msg
}

var (
	hexDigest   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	codePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	validStates = map[string]bool{
		StateBackedUp: true, StateArmed: true, StateStaged: true, StateValidated: true,
		StateReloaded: true, StateConfirmed: true, StateRolledBack: true, StateFailed: true,
	}
	validTimers = map[string]bool{"": true, "systemd": true, "detached": true}
)

// helperCommand is the argument vector of one verb. Arguments come only from
// fixed names, a validated ID and numbers or digests built here.
func helperCommand(verb, service string, id ID, arg string, stdin []byte) transport.Command {
	args := []string{verb, service, string(id)}
	if arg != "" {
		args = append(args, arg)
	}
	return transport.Command{Path: HelperPath, Args: args, Sudo: true, Stdin: stdin}
}

// callHelper runs one verb and parses its status line. A non-zero exit
// returns *HelperError together with the status, if the line was valid. A
// command that did not complete returns ErrUnreachable.
func callHelper(ctx context.Context, e transport.Executor, verb, service string, id ID, arg string, stdin []byte) (Status, error) {
	if _, ok := managedPaths[service]; !ok {
		return Status{}, fmt.Errorf("%w: unknown service %q", ErrInvalid, service)
	}
	if !idPattern.MatchString(string(id)) {
		return Status{}, fmt.Errorf("%w: malformed apply id", ErrInvalid)
	}
	res, err := e.Run(ctx, helperCommand(verb, service, id, arg, stdin))
	if err != nil {
		return Status{}, fmt.Errorf("%w: helper %s: %w", ErrUnreachable, verb, err)
	}
	st, perr := parseStatus(res.Stdout, id, service)
	if res.ExitCode != HelperOK {
		herr := &HelperError{Verb: verb, Exit: res.ExitCode}
		if perr == nil {
			herr.Code = st.Code
		}
		return st, herr
	}
	if perr != nil {
		return Status{}, fmt.Errorf("helper %s: %w", verb, perr)
	}
	return st, nil
}

// parseStatus accepts exactly one JSON object line whose fields are well
// formed and name this transaction and service.
func parseStatus(out []byte, id ID, service string) (Status, error) {
	line, ok := bytes.CutSuffix(out, []byte("\n"))
	if !ok || len(out) > maxHelperOutput || bytes.ContainsAny(line, "\n\r") {
		return Status{}, ErrHelperOutput
	}
	var st Status
	dec := json.NewDecoder(bytes.NewReader(line))
	if err := dec.Decode(&st); err != nil || dec.More() {
		return Status{}, ErrHelperOutput
	}
	switch {
	case st.TX != string(id), st.Service != service, !validStates[st.State], !validTimers[st.Timer],
		st.BackupSHA256 != "" && !hexDigest.MatchString(st.BackupSHA256),
		st.StagedSHA256 != "" && !hexDigest.MatchString(st.StagedSHA256),
		st.Code != "" && !codePattern.MatchString(st.Code):
		return Status{}, ErrHelperOutput
	}
	if st.Deadline != "" {
		if _, err := time.Parse(time.RFC3339, st.Deadline); err != nil {
			return Status{}, ErrHelperOutput
		}
	}
	return st, nil
}
