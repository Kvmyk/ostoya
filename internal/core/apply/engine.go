package apply

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/audit"
	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/transport"
)

// ActionPrefix starts the audit action of every step: crypto.apply.<step>.
const ActionPrefix = "crypto.apply."

// DefaultStepTimeout bounds one helper call or health check.
const DefaultStepTimeout = 60 * time.Second

var (
	// ErrInvalid reports a request the engine refuses before touching a host.
	ErrInvalid = errors.New("apply: invalid request")
	// ErrRolledBack reports a failed apply that was rolled back on every
	// host it touched.
	ErrRolledBack = errors.New("apply: failed and rolled back")
	// ErrTimerPending reports a failed apply that the engine could not roll
	// back on some host; the dead man's switch there restores the backup at
	// the deadline.
	ErrTimerPending = errors.New("apply: rollback left to the host timer")
	// ErrNoRun reports a Deploy or Restore outside an apply of this engine,
	// or for a host the apply has no session with.
	ErrNoRun = errors.New("apply: no apply in progress for this host")
	// ErrBusy reports a second concurrent transaction on one engine.
	ErrBusy = errors.New("apply: another transaction is running")
	// ErrHealth reports a failed health check.
	ErrHealth = errors.New("apply: health check failed")
	// ErrTimeBudget reports that too little time is left before the earliest
	// rollback deadline to continue with the next host.
	ErrTimeBudget = errors.New("apply: too little time left before the rollback deadline")
	// ErrNotDeployed reports a plugin that returned without deploying through
	// the engine.
	ErrNotDeployed = errors.New("apply: the plugin did not deploy through the engine")
)

// Verifier checks that a deployed change works. It must use a new
// connection of its own. Crypto plugins satisfy it.
type Verifier interface {
	Verify(ctx context.Context, h transport.Host, c plan.Change) error
}

// Deployer runs the deployment steps of one change. Plugins receive it with
// their WithDeployer option and call it from Apply and Rollback. The Engine
// implements it for the transaction in progress.
type Deployer interface {
	Deploy(ctx context.Context, h transport.Host, c plan.Change) (Applied, error)
	Restore(ctx context.Context, h transport.Host, a Applied) error
}

// Plugin is what the engine needs from a crypto plugin built with this
// engine as its Deployer. plugins.Plugin satisfies it.
type Plugin interface {
	Apply(ctx context.Context, h transport.Host, c plan.Change) (Applied, error)
	Verifier
}

// Recorder appends audit events. *audit.Writer satisfies it.
type Recorder interface {
	Append(ctx context.Context, ev audit.Event) (audit.Entry, error)
}

// Unit is one change and the plugin that applies it.
type Unit struct {
	Change plan.Change
	Plugin Plugin
}

// Target is one host and its changes.
type Target struct {
	Host  transport.Host
	Units []Unit
}

// Outcome is the final state of a transaction.
type Outcome string

// Outcomes.
const (
	OutcomeArmed        Outcome = "armed"
	OutcomeConfirmed    Outcome = "confirmed"
	OutcomeRolledBack   Outcome = "rolled-back"
	OutcomeTimerPending Outcome = "timer-pending"
	OutcomeFailed       Outcome = "failed"
)

// Result is what a transaction did.
type Result struct {
	ID      ID
	Outcome Outcome
	// Applied lists the changes the transaction touched, in order.
	Applied []Applied
	// Deadline is the earliest rollback deadline of the armed changes.
	Deadline time.Time
	// Pending names host/service pairs whose rollback is left to the timer.
	Pending []string
}

// Engine deploys changes transactionally (SPEC section 9). For each host it
// opens a session and keeps it open until the end of the transaction. Each
// change is backed up, the dead man's switch is armed before anything is
// written, then the file is staged, validated and reloaded. A new connection
// must then see the change and pass the plugin's health check. The canary
// host goes first and alone. Any failure rolls back every host touched.
// Every step is audited, and an audit failure stops the transaction.
type Engine struct {
	Conn  transport.Connector
	Audit Recorder
	// RollbackAfter is the dead man's switch delay (default 5 min).
	RollbackAfter time.Duration
	// StepTimeout bounds each helper call and health check (default 60 s).
	StepTimeout time.Duration
	// Actor is the audit actor (default "ostoya").
	Actor string
	// Now is the clock (default time.Now).
	Now func() time.Time

	mu  sync.Mutex
	cur *run
}

// run is the state of one transaction.
type run struct {
	id       ID
	hosts    map[string]transport.Host
	sessions map[string]transport.Executor
	units    []*unit
	byChange map[string]*unit
}

// unit tracks one change that was sent to a host.
type unit struct {
	a       Applied
	armed   bool
	written bool
	done    bool // rolled back or confirmed
}

func (e *Engine) actor() string {
	if e.Actor == "" {
		return "ostoya"
	}
	return e.Actor
}

func (e *Engine) now() time.Time {
	if e.Now == nil {
		return time.Now()
	}
	return e.Now()
}

func (e *Engine) stepTimeout() time.Duration {
	if e.StepTimeout <= 0 {
		return DefaultStepTimeout
	}
	return e.StepTimeout
}

func (e *Engine) rollbackAfter() (time.Duration, error) {
	d := e.RollbackAfter
	if d == 0 {
		d = DefaultRollbackAfter
	}
	if d < MinRollbackAfter || d > MaxRollbackAfter || d%time.Second != 0 {
		return 0, fmt.Errorf("%w: rollback delay must be whole seconds from %s to %s", ErrInvalid, MinRollbackAfter, MaxRollbackAfter)
	}
	return d, nil
}

// start claims the engine for one transaction.
func (e *Engine) start(r *run) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cur != nil {
		return ErrBusy
	}
	e.cur = r
	return nil
}

func (e *Engine) finish(r *run) {
	e.mu.Lock()
	if e.cur == r {
		e.cur = nil
	}
	e.mu.Unlock()
	for _, s := range r.sessions {
		_ = s.Close()
	}
}

// session returns the open session of the transaction in progress for h.
func (e *Engine) session(h transport.Host) (*run, transport.Executor, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cur == nil {
		return nil, nil, ErrNoRun
	}
	s, ok := e.cur.sessions[h.ID]
	if !ok {
		return nil, nil, ErrNoRun
	}
	return e.cur, s, nil
}

// checkTargets validates the request and returns the targets with the canary
// first. Nothing is contacted before it passes.
func checkTargets(targets []Target, canary string) ([]Target, error) {
	if len(targets) == 0 {
		return nil, fmt.Errorf("%w: no hosts", ErrInvalid)
	}
	seen := map[string]bool{}
	first := -1
	for i, t := range targets {
		switch {
		case t.Host.ID == "":
			return nil, fmt.Errorf("%w: host without an id", ErrInvalid)
		case seen[t.Host.ID]:
			return nil, fmt.Errorf("%w: host %s given twice", ErrInvalid, t.Host.ID)
		case len(t.Units) == 0:
			return nil, fmt.Errorf("%w: host %s has no changes", ErrInvalid, t.Host.ID)
		}
		seen[t.Host.ID] = true
		if t.Host.ID == canary {
			first = i
		}
		services := map[string]bool{}
		for _, u := range t.Units {
			if err := checkChange(t.Host, u.Change); err != nil {
				return nil, err
			}
			if u.Plugin == nil {
				return nil, fmt.Errorf("%w: %s %s has no plugin", ErrInvalid, t.Host.ID, u.Change.Service)
			}
			if services[u.Change.Service] {
				return nil, fmt.Errorf("%w: %s has two changes for %s", ErrInvalid, t.Host.ID, u.Change.Service)
			}
			services[u.Change.Service] = true
		}
	}
	switch {
	case canary == "":
		first = 0
	case first < 0:
		return nil, fmt.Errorf("%w: canary %s is not one of the hosts", ErrInvalid, canary)
	}
	ordered := []Target{targets[first]}
	for i, t := range targets {
		if i != first {
			ordered = append(ordered, t)
		}
	}
	return ordered, nil
}

// checkChange accepts only a change to the fixed managed file of a known
// service, with content within the helper's limit.
func checkChange(h transport.Host, c plan.Change) error {
	path, ok := ManagedPath(c.Service)
	switch {
	case !ok:
		return fmt.Errorf("%w: service %q cannot be deployed", ErrInvalid, c.Service)
	case c.ID == "":
		return fmt.Errorf("%w: change without an id", ErrInvalid)
	case c.HostID != h.ID:
		return fmt.Errorf("%w: change for %s given for host %s", ErrInvalid, c.HostID, h.ID)
	case c.Path != path:
		return fmt.Errorf("%w: %s may only change %s", ErrInvalid, c.Service, path)
	case len(c.After) == 0 || len(c.After) > transport.MaxInput:
		return fmt.Errorf("%w: %s content must be 1 to %d bytes", ErrInvalid, c.Service, transport.MaxInput)
	}
	return nil
}

// step is one audited fact. Data holds only ids, results, digests, the
// deadline, the timer and fixed codes.
type step struct {
	name, target, change string
	ok                   bool
	code                 string
	data                 map[string]string
}

func (e *Engine) record(ctx context.Context, id ID, s step) error {
	data := map[string]string{"apply_id": string(id), "result": "ok"}
	if !s.ok {
		data["result"] = "failed"
	}
	if s.change != "" {
		data["change_id"] = s.change
	}
	if s.code != "" {
		data["code"] = s.code
	}
	for k, v := range s.data {
		if v != "" {
			data[k] = v
		}
	}
	if e.Audit == nil {
		return errors.New("apply: no audit log")
	}
	// The audit entry is written even if the caller's context ended: a step
	// that happened must be recorded.
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.stepTimeout())
	defer cancel()
	if _, err := e.Audit.Append(actx, audit.Event{Actor: e.actor(), Action: ActionPrefix + s.name, Target: s.target, Data: data}); err != nil {
		return fmt.Errorf("apply: audit %s: %w", s.name, err)
	}
	return nil
}

// errCode turns an error into a short fixed code for the audit log.
func errCode(err error) string {
	var herr *HelperError
	switch {
	case err == nil:
		return ""
	case errors.As(err, &herr):
		if herr.Code != "" {
			return herr.Code
		}
		return "exit-" + strconv.Itoa(herr.Exit)
	case errors.Is(err, ErrUnreachable):
		return "unreachable"
	case errors.Is(err, ErrHelperOutput):
		return "bad-output"
	case errors.Is(err, ErrHealth):
		return "health"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	default:
		return "error"
	}
}

func unitTarget(hostID, service string) string { return hostID + "/" + service }

func hexSum(b [32]byte) string { return hex.EncodeToString(b[:]) }

// Apply deploys the targets as one transaction. On success every change is
// live and armed: run Confirm before Result.Deadline, or the hosts roll back.
// An error that wraps ErrRolledBack or ErrTimerPending means hosts were
// touched and restored (or will be by their timer); any other error means no
// host was changed.
func (e *Engine) Apply(ctx context.Context, targets []Target, canary string) (Result, error) {
	after, err := e.rollbackAfter()
	if err != nil {
		return Result{}, err
	}
	ordered, err := checkTargets(targets, canary)
	if err != nil {
		return Result{}, err
	}
	id, err := NewID()
	if err != nil {
		return Result{}, err
	}
	r := &run{
		id:       id,
		hosts:    map[string]transport.Host{},
		sessions: map[string]transport.Executor{},
		byChange: map[string]*unit{},
	}
	if err := e.start(r); err != nil {
		return Result{}, err
	}
	defer e.finish(r)

	res := Result{ID: id}
	if err := e.record(ctx, id, step{name: "begin", ok: true, data: map[string]string{
		"hosts":          strconv.Itoa(len(ordered)),
		"canary":         ordered[0].Host.ID,
		"rollback_after": strconv.Itoa(int(after / time.Second)),
	}}); err != nil {
		return res, err
	}

	var failure error
	for i, t := range ordered {
		if failure = e.applyHost(ctx, r, t, after, i == 0); failure != nil {
			break
		}
		if i == 0 && len(ordered) > 1 {
			if failure = e.record(ctx, id, step{name: "canary", target: t.Host.ID, ok: true}); failure != nil {
				break
			}
		}
	}
	if failure == nil {
		res.Outcome = OutcomeArmed
		res.Applied, res.Deadline = r.applied()
		if failure = e.record(ctx, id, step{name: "end", ok: true, data: map[string]string{
			"outcome":  string(OutcomeArmed),
			"deadline": res.Deadline.UTC().Format(time.RFC3339),
		}}); failure == nil {
			return res, nil
		}
	}

	res.Applied, _ = r.applied()
	if len(r.units) == 0 {
		res.Outcome = OutcomeFailed
		_ = e.record(ctx, id, step{name: "end", ok: false, code: errCode(failure), data: map[string]string{"outcome": string(OutcomeFailed)}})
		return res, failure
	}
	res.Outcome, res.Pending = e.rollbackAll(ctx, r)
	_ = e.record(ctx, id, step{name: "end", ok: false, code: errCode(failure), data: map[string]string{"outcome": string(res.Outcome)}})
	if res.Outcome == OutcomeTimerPending {
		return res, fmt.Errorf("%w: %w", ErrTimerPending, failure)
	}
	return res, fmt.Errorf("%w: %w", ErrRolledBack, failure)
}

// applied returns the touched changes and the earliest deadline.
func (r *run) applied() ([]Applied, time.Time) {
	var (
		out      []Applied
		earliest time.Time
	)
	for _, u := range r.units {
		out = append(out, u.a)
		if d := u.a.RollbackDeadline; !d.IsZero() && (earliest.IsZero() || d.Before(earliest)) {
			earliest = d
		}
	}
	return out, earliest
}

// applyHost deploys every change of one host over a session that stays open,
// then checks them over a new connection.
func (e *Engine) applyHost(ctx context.Context, r *run, t Target, after time.Duration, canary bool) error {
	h := t.Host
	if !canary {
		if _, earliest := r.applied(); !earliest.IsZero() && earliest.Sub(e.now()) < after/2 {
			_ = e.record(ctx, r.id, step{name: "budget", target: h.ID, code: "time-budget"})
			return fmt.Errorf("%s: %w", h.ID, ErrTimeBudget)
		}
	}
	octx, cancel := context.WithTimeout(ctx, e.stepTimeout())
	s, err := e.Conn.Open(octx, h)
	cancel()
	if err != nil {
		_ = e.record(ctx, r.id, step{name: "connect", target: h.ID, code: "unreachable"})
		return fmt.Errorf("%s: connect: %w", h.ID, err)
	}
	e.mu.Lock()
	r.hosts[h.ID] = h
	r.sessions[h.ID] = s
	e.mu.Unlock()
	if err := e.record(ctx, r.id, step{name: "connect", target: h.ID, ok: true, data: map[string]string{
		"address": h.Address, "port": strconv.Itoa(int(h.Port)), "user": h.User,
	}}); err != nil {
		return err
	}

	for _, u := range t.Units {
		c := u.Change
		a, err := u.Plugin.Apply(ctx, h, c)
		if err != nil {
			return fmt.Errorf("%s %s: %w", h.ID, c.Service, err)
		}
		got, ok := r.byChange[c.ID]
		if !ok || !got.written || a.ApplyID != r.id || a.AfterSHA256 != got.a.AfterSHA256 {
			_ = e.record(ctx, r.id, step{name: "deploy", target: unitTarget(h.ID, c.Service), change: c.ID, code: "not-deployed"})
			return fmt.Errorf("%s %s: %w", h.ID, c.Service, ErrNotDeployed)
		}
	}
	return e.health(ctx, r, t)
}

// health checks the host over a NEW connection while the original session
// stays open: the helper must report every change reloaded with the planned
// digest, and each plugin must pass its own check. The original session must
// still be alive afterwards.
func (e *Engine) health(ctx context.Context, r *run, t Target) error {
	h := t.Host
	hctx, cancel := context.WithTimeout(ctx, e.stepTimeout())
	defer cancel()
	fresh, err := e.openAfterReload(hctx, h)
	if err != nil {
		_ = e.record(ctx, r.id, step{name: "health", target: h.ID, code: "new-connection"})
		return fmt.Errorf("%s: %w: new connection: %w", h.ID, ErrHealth, err)
	}
	defer func() { _ = fresh.Close() }()
	for _, u := range t.Units {
		c := u.Change
		target := unitTarget(h.ID, c.Service)
		st, err := callHelper(hctx, fresh, VerbStatus, c.Service, r.id, "", nil)
		want := hexSum(r.byChange[c.ID].a.AfterSHA256)
		if err == nil && (st.State != StateReloaded || st.StagedSHA256 != want) {
			err = fmt.Errorf("%w: host reports state %s", ErrHealth, st.State)
		}
		if err != nil {
			_ = e.record(ctx, r.id, step{name: "health", target: target, change: c.ID, code: errCode(err)})
			return fmt.Errorf("%s: %w", target, err)
		}
		if err := u.Plugin.Verify(hctx, h, c); err != nil {
			_ = e.record(ctx, r.id, step{name: "health", target: target, change: c.ID, code: "verify"})
			return fmt.Errorf("%s: %w: %w", target, ErrHealth, err)
		}
		if err := e.record(ctx, r.id, step{name: "health", target: target, change: c.ID, ok: true}); err != nil {
			return err
		}
	}
	if p, ok := r.sessions[h.ID].(transport.Pinger); ok {
		if err := p.Ping(hctx); err != nil {
			_ = e.record(ctx, r.id, step{name: "session", target: h.ID, code: "session-lost"})
			return fmt.Errorf("%s: %w: the original session was lost", h.ID, ErrHealth)
		}
	}
	return nil
}

// Deploy runs backup, arm, stage, validate and reload for one change over
// the open session of the transaction in progress, auditing each step. The
// dead man's switch is armed before anything is written.
func (e *Engine) Deploy(ctx context.Context, h transport.Host, c plan.Change) (Applied, error) {
	r, s, err := e.session(h)
	if err != nil {
		return Applied{}, err
	}
	if err := checkChange(h, c); err != nil {
		return Applied{}, err
	}
	if _, dup := r.byChange[c.ID]; dup {
		return Applied{}, fmt.Errorf("%w: change %s deployed twice", ErrInvalid, c.ID)
	}
	after, err := e.rollbackAfter()
	if err != nil {
		return Applied{}, err
	}
	path, _ := ManagedPath(c.Service)
	u := &unit{a: Applied{
		ApplyID:     r.id,
		ChangeID:    c.ID,
		HostID:      h.ID,
		Service:     c.Service,
		Path:        path,
		BackupRef:   string(r.id) + "/" + c.Service,
		AfterSHA256: sha256.Sum256(c.After),
	}}
	// Registered before the first call: if its outcome is unknown, the
	// rollback still runs (the helper's rollback is idempotent).
	e.mu.Lock()
	r.units = append(r.units, u)
	r.byChange[c.ID] = u
	e.mu.Unlock()

	target := unitTarget(h.ID, c.Service)
	call := func(verb, arg string, stdin []byte, check func(Status) error, data func(Status) map[string]string) error {
		sctx, cancel := context.WithTimeout(ctx, e.stepTimeout())
		defer cancel()
		st, err := callHelper(sctx, s, verb, c.Service, r.id, arg, stdin)
		if err == nil && check != nil {
			err = check(st)
		}
		rec := step{name: verb, target: target, change: c.ID, ok: err == nil, code: errCode(err)}
		if err == nil && data != nil {
			rec.data = data(st)
		}
		if aerr := e.record(ctx, r.id, rec); aerr != nil {
			return errors.Join(err, aerr)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", target, err)
		}
		return nil
	}

	if err := call(VerbBackup, "", nil, func(st Status) error {
		if st.Existed {
			b, err := hex.DecodeString(st.BackupSHA256)
			if err != nil || len(b) != sha256.Size {
				return fmt.Errorf("%w: backup without a digest", ErrHelperOutput)
			}
			copy(u.a.BackupSHA256[:], b)
		}
		u.a.Existed = st.Existed
		return nil
	}, func(st Status) map[string]string {
		return map[string]string{"existed": strconv.FormatBool(st.Existed), "sha256_before": st.BackupSHA256}
	}); err != nil {
		return u.a, err
	}

	if err := call(VerbArm, strconv.Itoa(int(after/time.Second)), nil, func(st Status) error {
		deadline, err := time.Parse(time.RFC3339, st.Deadline)
		if err != nil || st.Timer == "" || st.State != StateArmed {
			return fmt.Errorf("%w: the dead man's switch was not confirmed armed", ErrHelperOutput)
		}
		u.a.RollbackDeadline, u.a.Timer, u.armed = deadline, st.Timer, true
		return nil
	}, func(st Status) map[string]string {
		return map[string]string{"deadline": st.Deadline, "timer": st.Timer}
	}); err != nil {
		return u.a, err
	}

	want := hexSum(u.a.AfterSHA256)
	// From here on the live file may differ from the backup.
	u.written = true
	if err := call(VerbStage, want, c.After, func(st Status) error {
		if st.StagedSHA256 != want {
			return fmt.Errorf("%w: the host wrote other bytes than planned", ErrHelperOutput)
		}
		return nil
	}, func(Status) map[string]string {
		return map[string]string{"sha256_after": want}
	}); err != nil {
		return u.a, err
	}
	if err := call(VerbValidate, "", nil, nil, nil); err != nil {
		return u.a, err
	}
	if err := call(VerbReload, "", nil, nil, nil); err != nil {
		return u.a, err
	}
	return u.a, nil
}

// Restore rolls back one change of the transaction in progress over its
// open session.
func (e *Engine) Restore(ctx context.Context, h transport.Host, a Applied) error {
	r, s, err := e.session(h)
	if err != nil {
		return err
	}
	if a.ApplyID != r.id {
		return fmt.Errorf("%w: change of another transaction", ErrNoRun)
	}
	u, ok := r.byChange[a.ChangeID]
	if !ok || u.a.HostID != h.ID {
		return fmt.Errorf("%w: unknown change", ErrNoRun)
	}
	herr, aerr := e.rollbackUnit(ctx, r.id, s, u)
	if herr == nil {
		u.done = true
	}
	return errors.Join(herr, aerr)
}

// rollbackUnit runs the helper's rollback for one change and audits it. It
// returns the host's error and the audit error separately: a host that was
// restored stays restored even if its audit entry could not be written. An
// expired transaction was already rolled back by the host timer.
func (e *Engine) rollbackUnit(ctx context.Context, id ID, s transport.Executor, u *unit) (hostErr, auditErr error) {
	sctx, cancel := context.WithTimeout(ctx, e.stepTimeout())
	defer cancel()
	_, err := callHelper(sctx, s, VerbRollback, u.a.Service, id, "", nil)
	var herr *HelperError
	if errors.As(err, &herr) && herr.Exit == HelperExpired {
		err = nil
	}
	rec := step{name: "rollback", target: unitTarget(u.a.HostID, u.a.Service), change: u.a.ChangeID, ok: err == nil, code: errCode(err)}
	auditErr = e.record(ctx, id, rec)
	if err != nil {
		return fmt.Errorf("%s: %w", rec.target, err), auditErr
	}
	return nil, auditErr
}

// rollbackAll restores every touched change in reverse order. It runs even
// if the caller's context ended. A dead original session is replaced by a
// new connection; if that fails too, the host timer is left to restore.
func (e *Engine) rollbackAll(ctx context.Context, r *run) (Outcome, []string) {
	ctx = context.WithoutCancel(ctx)
	var pending []string
	for i := len(r.units) - 1; i >= 0; i-- {
		u := r.units[i]
		if u.done {
			continue
		}
		err := ErrNoRun
		if s, ok := r.sessions[u.a.HostID]; ok && alive(ctx, s, e.stepTimeout()) {
			err, _ = e.rollbackUnit(ctx, r.id, s, u)
		}
		if err != nil && !isHelperFailure(err) {
			err = e.rollbackFresh(ctx, r.id, r.hosts[u.a.HostID], u)
		}
		target := unitTarget(u.a.HostID, u.a.Service)
		if err != nil && !u.written {
			// Stage was never sent, and the helper refuses to write without
			// it, so the live file is the backup. A timer armed in the
			// meantime only restores the same bytes.
			_ = e.record(ctx, r.id, step{name: "rollback", target: target, change: u.a.ChangeID, ok: true, code: "not-written"})
			err = nil
		}
		if err == nil {
			u.done = true
			continue
		}
		pending = append(pending, target)
		_ = e.record(ctx, r.id, step{name: "timer-pending", target: target, change: u.a.ChangeID, code: errCode(err), data: map[string]string{
			"deadline": formatTime(u.a.RollbackDeadline), "timer": u.a.Timer,
		}})
	}
	if len(pending) > 0 {
		return OutcomeTimerPending, pending
	}
	return OutcomeRolledBack, nil
}

// rollbackFresh rolls back over a new connection.
func (e *Engine) rollbackFresh(ctx context.Context, id ID, h transport.Host, u *unit) error {
	octx, cancel := context.WithTimeout(ctx, e.stepTimeout())
	s, err := e.Conn.Open(octx, h)
	cancel()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnreachable, err)
	}
	defer func() { _ = s.Close() }()
	err, _ = e.rollbackUnit(ctx, id, s, u)
	return err
}

// isHelperFailure reports an error from a helper that ran, as opposed to a
// connection problem.
func isHelperFailure(err error) bool {
	var herr *HelperError
	return errors.As(err, &herr) || errors.Is(err, ErrHelperOutput)
}

func alive(ctx context.Context, s transport.Executor, timeout time.Duration) bool {
	p, ok := s.(transport.Pinger)
	if !ok {
		return true
	}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return p.Ping(pctx) == nil
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
