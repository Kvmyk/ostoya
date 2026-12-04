package apply

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/audit"
	"github.com/Kvmyk/ostoya/internal/core/signing"
	"github.com/Kvmyk/ostoya/internal/core/transport"
)

// ErrUnknownApply reports an apply id that the audit log does not record.
var ErrUnknownApply = errors.New("apply: the audit log has no such apply")

// Record is a transaction as rebuilt from the signed audit log. The log is
// the only state Ostoya keeps about an apply, so confirm and rollback never
// trust an unsigned local file.
type Record struct {
	ID ID
	// Hosts are the hosts the transaction connected to, in order.
	Hosts []transport.Host
	// Applied are the changes sent to the hosts, in order.
	Applied []Applied
	// Outcome is the outcome of the last finished command on the
	// transaction, or empty if none finished.
	Outcome Outcome
}

// Load verifies the audit log (and its head, as audit.Scan does) and returns
// the transaction id. Any verification failure is returned; nothing read
// before it is used.
func Load(ctx context.Context, logPath, headPath string, trusted []signing.PublicKey, id ID) (Record, error) {
	if _, err := ParseID(string(id)); err != nil {
		return Record{}, err
	}
	rec := Record{ID: id}
	byTarget := map[string]int{}
	seenHost := map[string]bool{}
	_, err := audit.Scan(ctx, logPath, headPath, trusted, func(e audit.Entry) error {
		step, ok := strings.CutPrefix(e.Action, ActionPrefix)
		if !ok || e.Data["apply_id"] != string(id) {
			return nil
		}
		ok = e.Data["result"] == "ok"
		switch step {
		case "connect":
			if ok && !seenHost[e.Target] {
				h, err := hostFromEntry(e)
				if err != nil {
					return err
				}
				seenHost[e.Target] = true
				rec.Hosts = append(rec.Hosts, h)
			}
		case VerbBackup:
			i := strings.LastIndexByte(e.Target, '/')
			if i <= 0 {
				return errors.New("apply: backup entry without host/service target")
			}
			hostID, service := e.Target[:i], e.Target[i+1:]
			path, known := ManagedPath(service)
			if !known {
				return fmt.Errorf("apply: backup entry for unknown service %q", service)
			}
			if _, dup := byTarget[e.Target]; !dup {
				byTarget[e.Target] = len(rec.Applied)
				rec.Applied = append(rec.Applied, Applied{
					ApplyID: id, ChangeID: e.Data["change_id"], HostID: hostID,
					Service: service, Path: path, BackupRef: string(id) + "/" + service,
				})
			}
			if ok {
				a := &rec.Applied[byTarget[e.Target]]
				a.Existed = e.Data["existed"] == "true"
				if err := decodeSum(e.Data["sha256_before"], &a.BackupSHA256); err != nil {
					return err
				}
			}
		case VerbArm:
			if i, found := byTarget[e.Target]; found && ok {
				d, err := time.Parse(time.RFC3339, e.Data["deadline"])
				if err != nil {
					return errors.New("apply: arm entry without a valid deadline")
				}
				rec.Applied[i].RollbackDeadline, rec.Applied[i].Timer = d, e.Data["timer"]
			}
		case VerbStage:
			if i, found := byTarget[e.Target]; found && ok {
				if err := decodeSum(e.Data["sha256_after"], &rec.Applied[i].AfterSHA256); err != nil {
					return err
				}
			}
		case "end":
			rec.Outcome = Outcome(e.Data["outcome"])
		}
		return nil
	})
	if err != nil {
		return Record{}, fmt.Errorf("apply: read audit log: %w", err)
	}
	if len(rec.Hosts) == 0 {
		return Record{}, fmt.Errorf("%w: %s", ErrUnknownApply, id)
	}
	return rec, nil
}

func hostFromEntry(e audit.Entry) (transport.Host, error) {
	port, err := strconv.ParseUint(e.Data["port"], 10, 16)
	if err != nil || e.Data["address"] == "" || e.Data["user"] == "" {
		return transport.Host{}, errors.New("apply: connect entry without address, port and user")
	}
	return transport.Host{ID: e.Target, Address: e.Data["address"], Port: uint16(port), User: e.Data["user"]}, nil
}

func decodeSum(s string, out *[32]byte) error {
	if s == "" {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(out) {
		return errors.New("apply: audit entry with a malformed digest")
	}
	copy(out[:], b)
	return nil
}

// runFor prepares a run over a recorded transaction. Sessions are opened as
// needed, each a new connection.
func runFor(rec Record) (*run, error) {
	r := &run{
		id:       rec.ID,
		hosts:    map[string]transport.Host{},
		sessions: map[string]transport.Executor{},
		byChange: map[string]*unit{},
	}
	for _, h := range rec.Hosts {
		r.hosts[h.ID] = h
	}
	for _, a := range rec.Applied {
		if _, ok := r.hosts[a.HostID]; !ok {
			return nil, fmt.Errorf("%w: change for a host the apply never connected to", ErrInvalid)
		}
		var zero [32]byte
		u := &unit{a: a, armed: a.Timer != "", written: a.AfterSHA256 != zero}
		r.units = append(r.units, u)
		r.byChange[a.ChangeID] = u
	}
	if len(r.units) == 0 {
		return nil, fmt.Errorf("%w: the apply changed nothing", ErrInvalid)
	}
	return r, nil
}

// Confirm makes an armed transaction permanent. Over a new connection to
// every host, the helper must report each change reloaded with the recorded
// digest; only then is each change confirmed (its timer disarmed). If any
// host fails before or during confirmation, every change of the transaction
// is rolled back, so hosts never end up half confirmed on purpose.
func (e *Engine) Confirm(ctx context.Context, rec Record) (Result, error) {
	if rec.Outcome != OutcomeArmed {
		return Result{ID: rec.ID, Outcome: rec.Outcome}, fmt.Errorf("%w: apply %s is %s, not armed", ErrInvalid, rec.ID, outcomeName(rec.Outcome))
	}
	r, err := runFor(rec)
	if err != nil {
		return Result{ID: rec.ID}, err
	}
	if err := e.start(r); err != nil {
		return Result{ID: rec.ID}, err
	}
	defer e.finish(r)
	res := Result{ID: rec.ID}
	if err := e.record(ctx, r.id, step{name: "confirm-begin", ok: true}); err != nil {
		return res, err
	}

	failure := e.checkAll(ctx, r)
	if failure == nil {
		failure = e.confirmAll(ctx, r)
	}
	res.Applied, res.Deadline = r.applied()
	if failure == nil {
		res.Outcome = OutcomeConfirmed
		failure = e.record(ctx, r.id, step{name: "end", ok: true, data: map[string]string{"outcome": string(OutcomeConfirmed)}})
		if failure == nil {
			return res, nil
		}
	}
	for _, u := range r.units {
		u.done = false
	}
	res.Outcome, res.Pending = e.rollbackAll(ctx, r)
	_ = e.record(ctx, r.id, step{name: "end", ok: false, code: errCode(failure), data: map[string]string{"outcome": string(res.Outcome)}})
	if res.Outcome == OutcomeTimerPending {
		return res, fmt.Errorf("%w: %w", ErrTimerPending, failure)
	}
	return res, fmt.Errorf("%w: %w", ErrRolledBack, failure)
}

// checkAll opens a new connection to every host and checks every change.
func (e *Engine) checkAll(ctx context.Context, r *run) error {
	for _, u := range r.units {
		h := r.hosts[u.a.HostID]
		s, ok := r.sessions[h.ID]
		if !ok {
			octx, cancel := context.WithTimeout(ctx, e.stepTimeout())
			var err error
			s, err = e.Conn.Open(octx, h)
			cancel()
			if err != nil {
				_ = e.record(ctx, r.id, step{name: "check", target: h.ID, code: "unreachable"})
				return fmt.Errorf("%s: connect: %w", h.ID, err)
			}
			e.mu.Lock()
			r.sessions[h.ID] = s
			e.mu.Unlock()
		}
		target := unitTarget(h.ID, u.a.Service)
		sctx, cancel := context.WithTimeout(ctx, e.stepTimeout())
		st, err := callHelper(sctx, s, VerbStatus, u.a.Service, r.id, "", nil)
		cancel()
		if err == nil && (st.State != StateReloaded || st.StagedSHA256 != hexSum(u.a.AfterSHA256)) {
			err = fmt.Errorf("%w: host reports state %s", ErrHealth, st.State)
		}
		if aerr := e.record(ctx, r.id, step{name: "check", target: target, change: u.a.ChangeID, ok: err == nil, code: errCode(err)}); aerr != nil {
			return errors.Join(err, aerr)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", target, err)
		}
	}
	return nil
}

// confirmAll disarms every change.
func (e *Engine) confirmAll(ctx context.Context, r *run) error {
	for _, u := range r.units {
		target := unitTarget(u.a.HostID, u.a.Service)
		sctx, cancel := context.WithTimeout(ctx, e.stepTimeout())
		_, err := callHelper(sctx, r.sessions[u.a.HostID], VerbConfirm, u.a.Service, r.id, "", nil)
		cancel()
		if aerr := e.record(ctx, r.id, step{name: VerbConfirm, target: target, change: u.a.ChangeID, ok: err == nil, code: errCode(err)}); aerr != nil {
			return errors.Join(err, aerr)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", target, err)
		}
	}
	return nil
}

// Rollback restores every change of a recorded transaction, each over a new
// connection. A host that cannot be reached is left to its timer if the
// transaction was not confirmed.
func (e *Engine) Rollback(ctx context.Context, rec Record) (Result, error) {
	r, err := runFor(rec)
	if err != nil {
		return Result{ID: rec.ID}, err
	}
	if err := e.start(r); err != nil {
		return Result{ID: rec.ID}, err
	}
	defer e.finish(r)
	res := Result{ID: rec.ID}
	if err := e.record(ctx, r.id, step{name: "rollback-begin", ok: true}); err != nil {
		return res, err
	}
	res.Outcome, res.Pending = e.rollbackAll(ctx, r)
	res.Applied, res.Deadline = r.applied()
	if res.Outcome == OutcomeTimerPending && rec.Outcome == OutcomeConfirmed {
		// A confirmed change has no timer any more.
		res.Outcome = OutcomeFailed
	}
	aerr := e.record(ctx, r.id, step{name: "end", ok: res.Outcome == OutcomeRolledBack, data: map[string]string{"outcome": string(res.Outcome)}})
	switch res.Outcome {
	case OutcomeRolledBack:
		return res, aerr
	case OutcomeTimerPending:
		return res, fmt.Errorf("%w: %s", ErrTimerPending, strings.Join(res.Pending, ", "))
	default:
		return res, fmt.Errorf("apply: rollback failed on %s", strings.Join(res.Pending, ", "))
	}
}

func outcomeName(o Outcome) string {
	if o == "" {
		return "unfinished"
	}
	return string(o)
}
