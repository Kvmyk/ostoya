package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/apply"
	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/core/transport/transporttest"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/caddy"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/nginx"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/sshd"
)

// helperHosts is a minimal scripted ostoya-apply: it tracks the state per
// host and service and fails the verbs listed in fail.
type helperHosts struct {
	t      *testing.T
	script *transporttest.Script

	mu    sync.Mutex
	state map[string]string
	fail  map[string]int // "host verb" -> exit code; -1 drops the host
	down  map[string]bool
}

func newHelperHosts(t *testing.T) *helperHosts {
	h := &helperHosts{t: t, state: map[string]string{}, fail: map[string]int{}, down: map[string]bool{}}
	h.script = &transporttest.Script{
		OnOpen: func(host transport.Host) error {
			h.mu.Lock()
			defer h.mu.Unlock()
			if h.down[host.ID] {
				return errors.New("connection refused")
			}
			return nil
		},
		Handle: h.handle,
	}
	return h
}

func (h *helperHosts) get(host string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.state[host+" sshd"]
}

func (h *helperHosts) handle(host transport.Host, n int, c transport.Command) (transport.Result, error) {
	if c.Path != apply.HelperPath || !c.Sudo || len(c.Args) < 3 {
		h.t.Errorf("unexpected command %s", c.String())
		return transport.Result{ExitCode: 2}, nil
	}
	verb, service, tx := c.Args[0], c.Args[1], c.Args[2]
	h.mu.Lock()
	defer h.mu.Unlock()
	key := host.ID + " " + service
	exit, faulty := h.fail[host.ID+" "+verb]
	if faulty && exit < 0 {
		h.down[host.ID] = true
		for _, s := range h.script.Sessions() {
			if s.N == n {
				s.Drop()
			}
		}
		return transport.Result{}, transporttest.ErrDropped
	}
	st := apply.Status{TX: tx, Service: service, State: h.state[key]}
	staged := h.state[key+" staged"]
	switch verb {
	case apply.VerbBackup:
		st.State = apply.StateBackedUp
	case apply.VerbArm:
		st.State, st.Timer = apply.StateArmed, "detached"
		secs, _ := strconv.Atoi(c.Args[3])
		st.Deadline = time.Now().Add(time.Duration(secs) * time.Second).UTC().Format(time.RFC3339)
	case apply.VerbStage:
		sum := sha256.Sum256(c.Stdin)
		st.State, staged = apply.StateStaged, hex.EncodeToString(sum[:])
	case apply.VerbValidate:
		st.State = apply.StateValidated
	case apply.VerbReload:
		st.State = apply.StateReloaded
	case apply.VerbConfirm:
		st.State = apply.StateConfirmed
	case apply.VerbRollback:
		st.State = apply.StateRolledBack
	}
	if faulty {
		st.State = apply.StateRolledBack
	}
	h.state[key], h.state[key+" staged"] = st.State, staged
	st.StagedSHA256 = staged
	line, _ := json.Marshal(st)
	return transport.Result{Stdout: append(line, '\n'), Stderr: []byte("sshd: secret-stderr"), ExitCode: exit}, nil
}

// deployingPlugin stands in for a plugin built with WithDeployer.
type deployingPlugin struct {
	d    apply.Deployer
	fail error
}

func (p *deployingPlugin) Apply(ctx context.Context, h transport.Host, c plan.Change) (apply.Applied, error) {
	return p.d.Deploy(ctx, h, c)
}

func (p *deployingPlugin) Verify(context.Context, transport.Host, plan.Change) error { return p.fail }

type applyFixture struct {
	*planFixture
	helper   *helperHosts
	deps     applyDeps
	answer   string
	verify   error
	result   planResult
	endpoint endpointFunc
}

func newApplyFixture(t *testing.T) *applyFixture {
	t.Helper()
	f := &applyFixture{planFixture: newPlanFixture(t), helper: newHelperHosts(t), answer: "yes"}
	f.planFixture.deps.planner = func(_ context.Context, _ policy.Verified, states []inventory.State) (planResult, error) {
		f.planned++
		if f.result.diff != nil || f.result.failures != nil || f.result.unreachable != nil {
			return f.result, nil
		}
		var r planResult
		for _, s := range states {
			c := plan.Change{
				ID: s.HostID + "/sshd", HostID: s.HostID, Service: sshd.Name, Path: sshd.ManagedPath, Exists: true,
				Before: []byte("# old\n"), After: []byte("# Managed by Ostoya\nKexAlgorithms mlkem768x25519-sha256\n"),
			}
			r.changes = append(r.changes, c)
			r.diff = append(r.diff, c.UnifiedDiff()...)
		}
		return r, nil
	}
	f.deps = applyDeps{
		planDeps: f.planFixture.deps,
		connect:  func(credentials) (transport.Connector, error) { return f.helper.script, nil },
		plugins: func(_ transport.Connector, d apply.Deployer, ep endpointFunc) map[string]apply.Plugin {
			f.endpoint = ep
			return map[string]apply.Plugin{sshd.Name: &deployingPlugin{d: d, fail: f.verify}}
		},
	}
	f.deps.confirm = func(prompt string) (string, error) {
		f.prompts = append(f.prompts, prompt)
		return f.answer + "\n", nil
	}
	return f
}

func (f *applyFixture) applyArgs(extra ...string) []string {
	return append([]string{
		"--profile", f.signed("p.json", nil), "--host", "ostoya@host-a", "--host", "ostoya@host-b",
		"--identity", "id", "--known-hosts", "kh",
		"--audit-log", f.path("audit.jsonl"), "--audit-key", f.path("audit.key"), "--timeout", "5s",
	}, extra...)
}

func (f *applyFixture) runApply(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := runApply(context.Background(), f.deps, args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func (f *applyFixture) runTx(name string, args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := runTx(context.Background(), f.deps, name, args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func (f *applyFixture) txArgs(id string) []string {
	return []string{id, "--identity", "id", "--known-hosts", "kh",
		"--audit-log", f.path("audit.jsonl"), "--audit-key", f.path("audit.key"), "--timeout", "5s"}
}

var applyIDLine = regexp.MustCompile(`(?m)^apply-id: ([0-9a-f]{32})$`)

func TestApplyArmsThenConfirmAndRollback(t *testing.T) {
	f := newApplyFixture(t)
	code, stdout, stderr := f.runApply(f.applyArgs()...)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	m := applyIDLine.FindStringSubmatch(stdout)
	if m == nil || !strings.Contains(stdout, "+KexAlgorithms mlkem768x25519-sha256") {
		t.Fatalf("stdout = %q", stdout)
	}
	if len(f.prompts) != 1 || !strings.Contains(f.prompts[0], "canary host-a:22 first") {
		t.Fatalf("prompts = %q", f.prompts)
	}
	if !strings.Contains(stderr, "ostoya confirm "+m[1]) {
		t.Fatalf("stderr = %q", stderr)
	}
	for _, h := range []string{"host-a:22", "host-b:22"} {
		if f.helper.get(h) != apply.StateReloaded {
			t.Fatalf("%s state %s", h, f.helper.get(h))
		}
	}
	if code, _, stderr := f.runTx("confirm", f.txArgs(m[1])...); code != 0 {
		t.Fatalf("confirm: exit %d, stderr %q", code, stderr)
	}
	if f.helper.get("host-b:22") != apply.StateConfirmed {
		t.Fatal("not confirmed")
	}
	if code, _, stderr := f.runTx("confirm", f.txArgs(m[1])...); code != exitFailure || !strings.Contains(stderr, "not armed") {
		t.Fatalf("second confirm: exit %d, stderr %q", code, stderr)
	}
	if code, _, stderr := f.runTx("rollback", f.txArgs(m[1])...); code != 0 {
		t.Fatalf("rollback: exit %d, stderr %q", code, stderr)
	}
	if f.helper.get("host-a:22") != apply.StateRolledBack {
		t.Fatal("not rolled back")
	}
}

func TestApplyExitStatusOfFailures(t *testing.T) {
	t.Run("rolled back", func(t *testing.T) {
		f := newApplyFixture(t)
		f.helper.fail["host-b:22 validate"] = apply.HelperRestored
		code, _, stderr := f.runApply(f.applyArgs("--yes")...)
		if code != exitRolledBack || !strings.Contains(stderr, "rolled back") || strings.Contains(stderr, "secret-stderr") {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
		if f.helper.get("host-a:22") != apply.StateRolledBack {
			t.Fatal("canary not rolled back")
		}
	})
	t.Run("health check", func(t *testing.T) {
		f := newApplyFixture(t)
		f.verify = errors.New("no hybrid key exchange")
		if code, _, stderr := f.runApply(f.applyArgs("--yes")...); code != exitRolledBack {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
	})
	t.Run("timer pending", func(t *testing.T) {
		f := newApplyFixture(t)
		f.helper.fail["host-a:22 reload"] = -1
		code, _, stderr := f.runApply(f.applyArgs("--yes")...)
		if code != exitTimerPending || !strings.Contains(stderr, "host-a:22/sshd") {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
	})
	t.Run("unreachable before any change", func(t *testing.T) {
		f := newApplyFixture(t)
		f.helper.down["host-a:22"] = true
		if code, _, stderr := f.runApply(f.applyArgs("--yes")...); code != exitFailure {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
	})
}

func TestApplyAsksBeforeChangingAnything(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer string
		err    error
	}{{"no", "no", nil}, {"not a terminal", "", errors.New("confirmation needs an interactive terminal")}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newApplyFixture(t)
			f.answer = tc.answer
			if tc.err != nil {
				f.deps.confirm = func(string) (string, error) { return "", tc.err }
			}
			code, _, stderr := f.runApply(f.applyArgs()...)
			if code != exitFailure || !strings.Contains(stderr, "not confirmed") {
				t.Fatalf("exit %d, stderr %q", code, stderr)
			}
			if len(f.helper.script.Sessions()) != 0 {
				t.Fatal("a host was changed without confirmation")
			}
		})
	}
}

func TestApplyNeedsACleanPlan(t *testing.T) {
	for _, tc := range []struct {
		name   string
		result planResult
		want   int
	}{
		{"failure", planResult{diff: []byte{}, failures: []string{"host-a:22 nginx: plan withheld"}}, exitFailure},
		{"unreachable", planResult{diff: []byte{}, unreachable: []string{"host-a:22 sshd: too old"}}, exitUnreachable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newApplyFixture(t)
			f.result = tc.result
			code, _, stderr := f.runApply(f.applyArgs("--yes")...)
			if code != tc.want || !strings.Contains(stderr, "nothing applied") {
				t.Fatalf("exit %d, stderr %q", code, stderr)
			}
			if len(f.helper.script.Sessions()) != 0 {
				t.Fatal("a host was contacted")
			}
		})
	}
	t.Run("nothing to apply", func(t *testing.T) {
		f := newApplyFixture(t)
		f.result = planResult{diff: []byte{}, notes: []string{"host-a:22 sshd: no change needed"}}
		if code, _, stderr := f.runApply(f.applyArgs("--yes")...); code != 0 || !strings.Contains(stderr, "nothing to apply") {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
	})
}

func TestApplyCanary(t *testing.T) {
	f := newApplyFixture(t)
	code, _, stderr := f.runApply(f.applyArgs("--yes", "--canary", "host-b")...)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if first := f.helper.script.Sessions()[0]; first.Host.ID != "host-b:22" {
		t.Fatalf("first host = %s, want the canary", first.Host.ID)
	}
}

func TestApplyUsage(t *testing.T) {
	f := newApplyFixture(t)
	base := f.applyArgs()
	for name, args := range map[string][]string{
		"no host":         {"--profile", "p", "--identity", "id", "--known-hosts", "kh", "--audit-log", "a", "--audit-key", "k"},
		"root":            append(base, "--host", "root@host-c"),
		"duplicate host":  append(base, "--host", "ostoya@host-a"),
		"unknown canary":  append(base, "--canary", "host-z"),
		"short timer":     append(base, "--rollback-after", "5s"),
		"long timer":      append(base, "--rollback-after", "2h"),
		"fractional":      append(base, "--rollback-after", "90500ms"),
		"tls unknown":     append(base, "--tls-address", "host-z=10.0.0.1:443"),
		"bad server name": append(base, "--server-name", "a b"),
		"extra argument":  append(base, "now"),
	} {
		code, _, stderr := f.runApply(args...)
		if code != exitUsage || !strings.Contains(stderr, "Usage:") {
			t.Errorf("%s: exit %d, stderr %q", name, code, stderr)
		}
	}
	if len(f.helper.script.Sessions()) != 0 || f.planned != 0 {
		t.Fatal("a usage error contacted hosts")
	}
	if code, stdout, _ := f.runApply("--help"); code != 0 || !strings.Contains(stdout, "--rollback-after") {
		t.Fatalf("help: exit %d", code)
	}
}

func TestApplyEndpoints(t *testing.T) {
	o, err := parseApply([]string{
		"--profile", "p", "--host", "ostoya@nginx-new", "--host", "ostoya@web:2222", "--identity", "id", "--known-hosts", "kh",
		"--audit-log", "a", "--audit-key", "k",
		"--tls-address", "nginx-new=nginx-new:8443", "--server-name", "web=www.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	if addr, name := o.endpoint(o.hosts[0]); addr != "nginx-new:8443" || name != "nginx-new" {
		t.Fatalf("nginx-new endpoint = %s %s", addr, name)
	}
	if addr, name := o.endpoint(o.hosts[1]); addr != "web:443" || name != "www.example" {
		t.Fatalf("web endpoint = %s %s", addr, name)
	}
	o, err = parseApply([]string{
		"--profile", "p", "--host", "ostoya@a", "--identity", "id", "--known-hosts", "kh",
		"--audit-log", "a", "--audit-key", "k", "--tls-address", "10.0.0.5", "--server-name", "a.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	if addr, name := o.endpoint(o.hosts[0]); addr != "10.0.0.5:443" || name != "a.example" {
		t.Fatalf("default endpoint = %s %s", addr, name)
	}
}

func TestApplyPassesTheEndpointToPlugins(t *testing.T) {
	f := newApplyFixture(t)
	if code, _, stderr := f.runApply(f.applyArgs("--yes", "--tls-address", "host-a=10.1.1.1:8443")...); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if addr, _ := f.endpoint(transport.Host{ID: "host-a:22", Address: "host-a", Port: 22}); addr != "10.1.1.1:8443" {
		t.Fatalf("endpoint = %s", addr)
	}
}

func TestTxUsageAndUnknownApply(t *testing.T) {
	f := newApplyFixture(t)
	for name, args := range map[string][]string{
		"no id":       {"--identity", "id", "--known-hosts", "kh", "--audit-log", "a", "--audit-key", "k"},
		"bad id":      f.txArgs("../etc"),
		"upper id":    f.txArgs(strings.Repeat("A", 32)),
		"no audit":    {strings.Repeat("a", 32), "--identity", "id", "--known-hosts", "kh"},
		"no identity": {strings.Repeat("a", 32), "--audit-log", "a", "--audit-key", "k"},
		"two ids":     append(f.txArgs(strings.Repeat("a", 32)), strings.Repeat("b", 32)),
	} {
		if code, _, stderr := f.runTx("confirm", args...); code != exitUsage {
			t.Errorf("%s: exit %d, stderr %q", name, code, stderr)
		}
	}
	f.accept()
	if code, _, stderr := f.runTx("rollback", f.txArgs(strings.Repeat("a", 32))...); code != exitFailure || !strings.Contains(stderr, "no such apply") {
		t.Fatalf("unknown apply: exit %d, stderr %q", code, stderr)
	}
}

// The helper and the plugins must agree on the only file each service may
// change.
func TestManagedPathsMatchThePlugins(t *testing.T) {
	for service, want := range map[string]string{sshd.Name: sshd.ManagedPath, nginx.Name: nginx.ManagedPath, caddy.Name: caddy.ManagedPath} {
		if got, ok := apply.ManagedPath(service); !ok || got != want {
			t.Errorf("%s: apply uses %q, the plugin %q", service, got, want)
		}
		if _, ok := managedPaths[service]; !ok {
			t.Errorf("%s missing from the planner", service)
		}
	}
}

func TestCryptoPluginsForCoversTheDeployableServices(t *testing.T) {
	got := applyPlugins(nil, &apply.Engine{}, nil)
	for _, s := range []string{sshd.Name, nginx.Name, caddy.Name} {
		if got[s] == nil {
			t.Errorf("no deploying plugin for %s", s)
		}
	}
	if len(got) != 3 {
		t.Errorf("plugins = %d, want 3", len(got))
	}
}
