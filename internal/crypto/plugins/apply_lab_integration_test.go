//go:build integration

// K3 acceptance on the lab targets (SPEC section 13). These tests use the
// apply contract only: the plugins, the apply.Deployer returned by
// newLabDeployer and the JSON protocol of the root helper.

package plugins_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/apply"
	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/core/transport/transporttest"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/nginx"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/sshd"
	"github.com/Kvmyk/ostoya/internal/crypto/probe"
)

// labVerifier is the health check the engine runs; the plugins satisfy it.
type labVerifier interface {
	Verify(context.Context, transport.Host, plan.Change) error
}

// newLabDeployer returns the apply engine. The engine must use conn for
// every connection to the host, v as health check and timeout as the dead
// man's switch delay, with a fresh audit log.
//
// TODO(merge): construct the engine of internal/core/apply here. The test
// fails until then, so the acceptance criteria cannot pass unnoticed.
func newLabDeployer(t *testing.T, conn transport.Connector, v labVerifier, timeout time.Duration) apply.Deployer {
	t.Helper()
	t.Fatalf("apply engine not wired into newLabDeployer (timeout %s, %T, %T)", timeout, conn, v)
	return nil
}

var errCut = errors.New("lab: connection dropped")

// wire records the transaction id the engine uses and can drop every
// connection right after a successful reload.
type wire struct {
	inner          transport.Connector
	cutAfterReload bool

	mu   sync.Mutex
	cut  bool
	tx   string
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

func (w *wire) applyID() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.tx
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
	if c.Path != apply.HelperPath || len(c.Args) < 3 {
		return res, err
	}
	switch c.Args[0] {
	case "backup":
		x.w.mu.Lock()
		x.w.tx = c.Args[2]
		x.w.mu.Unlock()
	case "reload":
		if x.w.cutAfterReload && err == nil && res.ExitCode == 0 {
			x.w.drop()
			return transport.Result{}, errCut
		}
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

func (s applyService) plugin(t *testing.T, w *wire, timeout time.Duration) plugins.Plugin {
	t.Helper()
	return s.new(w, newLabDeployer(t, w, s.new(w, nil), timeout))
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

type helperStatus struct {
	TX    string `json:"tx"`
	State string `json:"state"`
	Timer string `json:"timer"`
}

// helper runs a helper verb over a new connection of its own.
func helper(ctx context.Context, conn transport.Connector, host, verb, service, tx string) (helperStatus, int, error) {
	var st helperStatus
	e, err := conn.Open(ctx, transporttest.LabHost(host))
	if err != nil {
		return st, 0, err
	}
	defer func() { _ = e.Close() }()
	res, err := e.Run(ctx, transport.Command{Path: apply.HelperPath, Args: []string{verb, service, tx}, Sudo: true})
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
			return fmt.Errorf("%s: offers = %q, %v; want %q", host, got, err, before)
		}
		return nil
	})
	st, err := s.new(conn, nil).Inspect(ctx, transporttest.LabHost(host))
	if err != nil || st.ManagedFile.Status != inventory.ManagedAbsent {
		t.Fatalf("%s: managed file = %q, %v; want absent", host, st.ManagedFile.Status, err)
	}
}

// restoreOnFailure leaves the shared lab target clean if a test stops early.
func restoreOnFailure(t *testing.T, conn transport.Connector, host, service string, w *wire) {
	t.Helper()
	t.Cleanup(func() {
		if !t.Failed() || w.applyID() == "" {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if st, code, err := helper(ctx, conn, host, "rollback", service, w.applyID()); err != nil || code != 0 {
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
			w := &wire{inner: conn}
			p := s.plugin(t, w, 5*time.Minute)
			restoreOnFailure(t, conn, s.good, s.name, w)

			a, err := p.Apply(ctx, h, c)
			if err != nil {
				t.Fatal(err)
			}
			if string(a.ApplyID) != w.applyID() || a.Service != s.name || a.Path != c.Path || a.Existed ||
				a.AfterSHA256 != sha256.Sum256(c.After) || a.Timer != "detached" || !a.RollbackDeadline.After(time.Now()) {
				t.Errorf("Applied = %+v", a)
			}
			if err := p.Verify(ctx, h, c); err != nil {
				t.Fatal(err)
			}
			st, code, err := helper(ctx, conn, s.good, "confirm", s.name, string(a.ApplyID))
			if err != nil || code != 0 || st.State != "confirmed" {
				t.Fatalf("confirm = %+v, exit %d, %v", st, code, err)
			}

			got := mustOffers(ctx, t, s, s.good)
			if s.name == sshd.Name {
				if !slices.Contains(strings.Split(got, ","), "mlkem768x25519-sha256") {
					t.Errorf("offers = %q", got)
				}
			} else if !strings.Contains(got, "TLS 1.3/X25519MLKEM768") || strings.Contains(got, "TLS 1.2") {
				t.Errorf("offers = %q", got)
			}

			if err := p.Rollback(ctx, h, a); err != nil {
				t.Fatal(err)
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
			w := &wire{inner: conn}
			p := s.plugin(t, w, 5*time.Minute)
			restoreOnFailure(t, conn, s.broken, s.name, w)

			_, err := p.Apply(ctx, h, c)
			if err == nil || errors.Is(err, plugins.ErrInvalidChange) || errors.Is(err, plugins.ErrStaleChange) || w.applyID() == "" {
				t.Fatalf("Apply = %v (apply id %q); want a failed validation", err, w.applyID())
			}
			st, code, err := helper(ctx, conn, s.broken, "status", s.name, w.applyID())
			if err != nil || code != 0 || st.State != "rolled-back" {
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
			p := s.plugin(t, w, timeout)
			restoreOnFailure(t, conn, s.good, s.name, w)

			if _, err := p.Apply(ctx, h, c); err == nil || !w.isCut() {
				t.Fatalf("Apply = %v, dropped %v; want a failure after the drop", err, w.isCut())
			}
			tx := w.applyID()
			// Still pending: only the timer on the host can undo it now.
			eventually(ctx, t, 10*time.Second, func() error {
				st, code, err := helper(ctx, conn, s.good, "status", s.name, tx)
				if err != nil || code != 0 || st.State != "reloaded" || st.Timer != "detached" {
					return fmt.Errorf("status after the drop = %+v, exit %d, %v", st, code, err)
				}
				return nil
			})
			eventually(ctx, t, timeout+time.Minute, func() error {
				st, code, err := helper(ctx, conn, s.good, "status", s.name, tx)
				if err != nil || st.State != "rolled-back" {
					return fmt.Errorf("status = %+v, exit %d, %v; want rolled-back", st, code, err)
				}
				return nil
			})
			assertRestored(ctx, t, s, conn, s.good, before)
			st, code, err := helper(ctx, conn, s.good, "confirm", s.name, tx)
			if err != nil || code != 6 || st.State == "confirmed" {
				t.Fatalf("late confirm = %+v, exit %d, %v; want exit 6", st, code, err)
			}
		})
	}
}
