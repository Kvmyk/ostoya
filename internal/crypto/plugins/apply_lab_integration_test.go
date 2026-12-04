//go:build integration

// K3 acceptance on the lab targets (SPEC section 13), through the real apply
// engine, the crypto plugins and the root helper.

package plugins_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/apply"
	"github.com/Kvmyk/ostoya/internal/core/audit"
	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/signing"
	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/core/transport/transporttest"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/nginx"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/sshd"
	"github.com/Kvmyk/ostoya/internal/crypto/probe"
)

// labEngine is the real apply engine with an audit log of its own.
type labEngine struct {
	*apply.Engine
	log string
	key *signing.PrivateKey
}

// newLabEngine returns an engine that uses conn for every connection to a
// host and timeout as the dead man's switch delay.
func newLabEngine(ctx context.Context, t *testing.T, conn transport.Connector, timeout time.Duration) *labEngine {
	t.Helper()
	key, err := signing.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(t.TempDir(), "audit.jsonl")
	w, err := audit.Open(ctx, log, key, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := w.Close(); err != nil {
			t.Error(err)
		}
	})
	return &labEngine{
		Engine: &apply.Engine{Conn: conn, Audit: w, RollbackAfter: timeout, StepTimeout: time.Minute},
		log:    log,
		key:    key,
	}
}

// load rebuilds a transaction from the signed audit log, as the confirm and
// rollback commands do.
func (e *labEngine) load(ctx context.Context, t *testing.T, id apply.ID) apply.Record {
	t.Helper()
	rec, err := apply.Load(ctx, e.log, audit.HeadPathFor(e.log), []signing.PublicKey{e.key.Public()}, id)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

var (
	errCut    = errors.New("lab: connection dropped")
	errNotYet = errors.New("lab: expected state not reached")
)

// wire can drop every connection right after a successful reload.
type wire struct {
	inner          transport.Connector
	cutAfterReload bool

	mu   sync.Mutex
	cut  bool
	open []transport.Executor
}

func (w *wire) Open(ctx context.Context, h transport.Host) (transport.Executor, error) {
	if w.isCut() {
		return nil, errCut
	}
	e, err := w.inner.Open(ctx, h)
	if err != nil {
		return nil, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.open = append(w.open, e)
	return &wireExecutor{w: w, e: e}, nil
}

func (w *wire) isCut() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.cut
}

func (w *wire) drop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.cut = true
	for _, e := range w.open {
		_ = e.Close()
	}
}

type wireExecutor struct {
	w *wire
	e transport.Executor
}

func (x *wireExecutor) Run(ctx context.Context, c transport.Command) (transport.Result, error) {
	if x.w.isCut() {
		return transport.Result{}, errCut
	}
	res, err := x.e.Run(ctx, c)
	if x.w.cutAfterReload && err == nil && res.ExitCode == 0 &&
		c.Path == apply.HelperPath && len(c.Args) > 0 && c.Args[0] == apply.VerbReload {
		x.w.drop()
		return transport.Result{}, errCut
	}
	return res, err
}

// Ping forwards the optional liveness check of the SSH executor.
func (x *wireExecutor) Ping(ctx context.Context) error {
	if x.w.isCut() {
		return errCut
	}
	if p, ok := x.e.(interface{ Ping(context.Context) error }); ok {
		return p.Ping(ctx)
	}
	return nil
}

func (x *wireExecutor) Close() error { return x.e.Close() }

// applyService describes one plugin under test.
type applyService struct {
	name string
	new  func(transport.Connector, apply.Deployer) plugins.Plugin
	// good can take the lab profile; broken runs software that rejects the
	// names planned for good.
	good, broken string
}

func applyServices() []applyService {
	return []applyService{
		{
			name: sshd.Name, good: "ssh-new", broken: "ssh-old",
			new: func(c transport.Connector, d apply.Deployer) plugins.Plugin { return sshd.New(c, sshd.WithDeployer(d)) },
		},
		{
			name: nginx.Name, good: "nginx-new", broken: "nginx-old",
			new: func(c transport.Connector, d apply.Deployer) plugins.Plugin {
				return nginx.New(c, nginx.WithDeployer(d))
			},
		},
	}
}

// deploy applies c to h through a fresh engine and the plugin of s.
func (s applyService) deploy(ctx context.Context, t *testing.T, w *wire, h transport.Host, c plan.Change, timeout time.Duration) (*labEngine, plugins.Plugin, apply.Result, error) {
	t.Helper()
	e := newLabEngine(ctx, t, w, timeout)
	p := s.new(w, e.Engine)
	res, err := e.Apply(ctx, []apply.Target{{Host: h, Units: []apply.Unit{{Change: c, Plugin: p}}}}, "")
	restoreOnFailure(ctx, t, w.inner, h.ID, s.name, res.ID)
	return e, p, res, err
}

func labContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)
	return ctx
}

// planGood plans the lab profile on the target that supports it.
func planGood(ctx context.Context, t *testing.T, s applyService, conn transport.Connector) plan.Change {
	t.Helper()
	p := s.new(conn, nil)
	st, err := p.Inspect(ctx, transporttest.LabHost(s.good))
	if err != nil {
		t.Fatal(err)
	}
	if st.ManagedFile.Status != inventory.ManagedAbsent {
		t.Fatalf("%s: managed file is %s before the test; run make lab-down lab-up", s.good, st.ManagedFile.Status)
	}
	changes, err := p.Plan(ctx, st, labProfile())
	if err != nil || len(changes) != 1 {
		t.Fatalf("%s: Plan = %+v, %v", s.good, changes, err)
	}
	return changes[0]
}

// offers describes what the running service negotiates.
func offers(ctx context.Context, s applyService, host string) (string, error) {
	if s.name == sshd.Name {
		res, err := probe.ProbeSSH(ctx, host+":22")
		if err != nil {
			return "", err
		}
		return strings.Join(res.Kex, ","), nil
	}
	res, err := probe.ProbeTLS(ctx, host+":443", probe.TLSOptions{
		ServerName: host,
		Versions:   []uint16{tls.VersionTLS12, tls.VersionTLS13},
		Groups:     []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256},
	})
	if err != nil {
		return "", err
	}
	var out []string
	for _, tr := range res.Trials {
		if tr.Outcome == probe.Accepted {
			out = append(out, fmt.Sprintf("%s/%s", tls.VersionName(tr.RequestedVersion), tr.RequestedGroup))
		}
	}
	return strings.Join(out, ","), nil
}

func mustOffers(ctx context.Context, t *testing.T, s applyService, host string) string {
	t.Helper()
	o, err := offers(ctx, s, host)
	if err != nil || o == "" {
		t.Fatalf("%s: offers = %q, %v", host, o, err)
	}
	return o
}

// eventually repeats check until it succeeds or the window closes.
func eventually(ctx context.Context, t *testing.T, window time.Duration, check func() error) {
	t.Helper()
	deadline := time.Now().Add(window)
	for {
		err := check()
		if err == nil {
			return
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
	}
}

// helper runs a helper verb over a new connection of its own.
func helper(ctx context.Context, conn transport.Connector, host, verb, service string, id apply.ID) (apply.Status, int, error) {
	var st apply.Status
	e, err := conn.Open(ctx, transporttest.LabHost(host))
	if err != nil {
		return st, 0, err
	}
	defer func() { _ = e.Close() }()
	res, err := e.Run(ctx, transport.Command{Path: apply.HelperPath, Args: []string{verb, service, id.String()}, Sudo: true})
	if err != nil {
		return st, 0, err
	}
	if err := json.Unmarshal(bytes.TrimSpace(res.Stdout), &st); err != nil {
		return st, res.ExitCode, fmt.Errorf("helper %s: exit %d: %w", verb, res.ExitCode, err)
	}
	return st, res.ExitCode, nil
}

// assertRestored waits until the service offers before again and checks that
// the managed file is gone.
func assertRestored(ctx context.Context, t *testing.T, s applyService, conn transport.Connector, host, before string) {
	t.Helper()
	eventually(ctx, t, 30*time.Second, func() error {
		got, err := offers(ctx, s, host)
		if err != nil || got != before {
			return fmt.Errorf("%s: offers = %q, want %q: %w", host, got, before, errors.Join(errNotYet, err))
		}
		return nil
	})
	st, err := s.new(conn, nil).Inspect(ctx, transporttest.LabHost(host))
	if err != nil || st.ManagedFile.Status != inventory.ManagedAbsent {
		t.Fatalf("%s: managed file = %q, %v; want absent", host, st.ManagedFile.Status, err)
	}
}

// restoreOnFailure leaves the shared lab target clean if a test fails.
func restoreOnFailure(ctx context.Context, t *testing.T, conn transport.Connector, host, service string, id apply.ID) {
	t.Helper()
	t.Cleanup(func() {
		if !t.Failed() || id == "" {
			return
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		if st, code, err := helper(ctx, conn, host, apply.VerbRollback, service, id); err != nil || code != 0 {
			t.Logf("%s: cleanup rollback: state %q exit %d: %v", host, st.State, code, err)
		}
	})
}

// K3: enable mlkem768x25519-sha256 on ssh-new and X25519MLKEM768 on
// nginx-new, then confirm.
func TestLabApplyConfirm(t *testing.T) {
	conn := transporttest.LabConnector(t)
	for _, s := range applyServices() {
		t.Run(s.good, func(t *testing.T) {
			ctx := labContext(t)
			h := transporttest.LabHost(s.good)
			before := mustOffers(ctx, t, s, s.good)
			c := planGood(ctx, t, s, conn)

			e, p, res, err := s.deploy(ctx, t, &wire{inner: conn}, h, c, 5*time.Minute)
			if err != nil || res.Outcome != apply.OutcomeArmed || len(res.Applied) != 1 {
				t.Fatalf("Apply = %+v, %v", res, err)
			}
			a := res.Applied[0]
			if a.ApplyID != res.ID || a.Service != s.name || a.Path != c.Path || a.Existed ||
				a.AfterSHA256 != sha256.Sum256(c.After) || a.Timer != "detached" || !a.RollbackDeadline.After(time.Now()) {
				t.Errorf("Applied = %+v", a)
			}
			if err := p.Verify(ctx, h, c); err != nil {
				t.Fatal(err)
			}
			confirmed, err := e.Confirm(ctx, e.load(ctx, t, res.ID))
			if err != nil || confirmed.Outcome != apply.OutcomeConfirmed {
				t.Fatalf("Confirm = %+v, %v", confirmed, err)
			}

			got := mustOffers(ctx, t, s, s.good)
			if s.name == sshd.Name {
				if !slices.Contains(strings.Split(got, ","), "mlkem768x25519-sha256") {
					t.Errorf("offers = %q", got)
				}
			} else if !strings.Contains(got, "TLS 1.3/X25519MLKEM768") || strings.Contains(got, "TLS 1.2") {
				t.Errorf("offers = %q", got)
			}
			t.Logf("%s offers after confirm: %s", s.good, got)

			restored, err := e.Rollback(ctx, e.load(ctx, t, res.ID))
			if err != nil || restored.Outcome != apply.OutcomeRolledBack {
				t.Fatalf("Rollback = %+v, %v", restored, err)
			}
			assertRestored(ctx, t, s, conn, s.good, before)
		})
	}
}

// K3: a configuration the installed software rejects fails validation and is
// rolled back automatically.
func TestLabApplyBrokenConfigRollsBack(t *testing.T) {
	conn := transporttest.LabConnector(t)
	for _, s := range applyServices() {
		t.Run(s.broken, func(t *testing.T) {
			ctx := labContext(t)
			h := transporttest.LabHost(s.broken)
			before := mustOffers(ctx, t, s, s.broken)
			// The planner would never propose these names for this host.
			c := planGood(ctx, t, s, conn)
			c.HostID, c.ID = h.ID, h.ID+"/"+s.name

			_, _, res, err := s.deploy(ctx, t, &wire{inner: conn}, h, c, 5*time.Minute)
			var herr *apply.HelperError
			if !errors.Is(err, apply.ErrRolledBack) || res.Outcome != apply.OutcomeRolledBack ||
				!errors.As(err, &herr) || herr.Verb != apply.VerbValidate || herr.Exit != apply.HelperRestored {
				t.Fatalf("Apply = %+v, %v; want a failed validation rolled back", res, err)
			}
			st, code, err := helper(ctx, conn, s.broken, apply.VerbStatus, s.name, res.ID)
			if err != nil || code != 0 || st.State != apply.StateRolledBack {
				t.Fatalf("status = %+v, exit %d, %v", st, code, err)
			}
			assertRestored(ctx, t, s, conn, s.broken, before)
		})
	}
}

// K3: the connection drops after the reload, so neither confirm nor rollback
// can reach the host. Its timer restores the backup and a late confirm fails.
func TestLabApplyDroppedConnectionTimerRollsBack(t *testing.T) {
	const timeout = 30 * time.Second
	conn := transporttest.LabConnector(t)
	for _, s := range applyServices() {
		t.Run(s.good, func(t *testing.T) {
			ctx := labContext(t)
			h := transporttest.LabHost(s.good)
			before := mustOffers(ctx, t, s, s.good)
			c := planGood(ctx, t, s, conn)
			w := &wire{inner: conn, cutAfterReload: true}

			e, _, res, err := s.deploy(ctx, t, w, h, c, timeout)
			if !errors.Is(err, apply.ErrTimerPending) || res.Outcome != apply.OutcomeTimerPending || !w.isCut() {
				t.Fatalf("Apply = %+v, %v, dropped %v; want the rollback left to the timer", res, err, w.isCut())
			}
			// Still pending: only the timer on the host can undo it now.
			eventually(ctx, t, 10*time.Second, func() error {
				st, code, err := helper(ctx, conn, s.good, apply.VerbStatus, s.name, res.ID)
				if err != nil || code != 0 || st.State != apply.StateReloaded || st.Timer != "detached" {
					return fmt.Errorf("status after the drop = %+v, exit %d: %w", st, code, errors.Join(errNotYet, err))
				}
				return nil
			})
			eventually(ctx, t, timeout+time.Minute, func() error {
				st, code, err := helper(ctx, conn, s.good, apply.VerbStatus, s.name, res.ID)
				if err != nil || st.State != apply.StateRolledBack {
					return fmt.Errorf("status = %+v, exit %d, want rolled-back: %w", st, code, errors.Join(errNotYet, err))
				}
				return nil
			})
			assertRestored(ctx, t, s, conn, s.good, before)

			// A late confirm fails, both through the engine and on the host.
			e.Conn = conn
			if late, err := e.Confirm(ctx, e.load(ctx, t, res.ID)); err == nil {
				t.Errorf("late Confirm = %+v; want an error", late)
			}
			st, code, err := helper(ctx, conn, s.good, apply.VerbConfirm, s.name, res.ID)
			if err != nil || code != apply.HelperExpired || st.State == apply.StateConfirmed {
				t.Fatalf("late confirm = %+v, exit %d, %v; want exit 6", st, code, err)
			}
		})
	}
}
