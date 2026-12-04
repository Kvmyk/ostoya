package apply

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/signing"
	"github.com/Kvmyk/ostoya/internal/core/transport"
)

var deploySteps = []string{"backup sshd", "arm sshd", "stage sshd", "validate sshd", "reload sshd"}

func TestIDs(t *testing.T) {
	id, err := NewID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseID(string(id)); err != nil {
		t.Fatalf("ParseID(NewID()) = %v", err)
	}
	other, _ := NewID()
	if other == id {
		t.Fatal("two ids are equal")
	}
	for _, bad := range []string{"", "ABCDEF0123456789abcdef0123456789", strings.Repeat("a", 31), strings.Repeat("a", 33), "../" + strings.Repeat("a", 29), strings.Repeat("g", 32)} {
		if _, err := ParseID(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("ParseID(%q) accepted", bad)
		}
	}
}

func TestApplyRunsTheSequenceAndLeavesHostsArmed(t *testing.T) {
	f := newFixture(t, "a", "b")
	res, err := f.apply()
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != OutcomeArmed || len(res.Applied) != 2 {
		t.Fatalf("result = %+v", res)
	}
	want := append(slices.Clone(deploySteps), "status sshd")
	for _, h := range []string{"a:22", "b:22"} {
		if got := f.sim.verbs(h); !slices.Equal(got, want) {
			t.Fatalf("%s helper calls = %v, want %v", h, got, want)
		}
		if f.sim.state(h, ServiceSSHD) != StateReloaded {
			t.Fatalf("%s state = %s", h, f.sim.state(h, ServiceSSHD))
		}
	}
	a := res.Applied[0]
	if a.ApplyID != res.ID || a.Timer != "detached" || !a.RollbackDeadline.Equal(simNow.Add(DefaultRollbackAfter)) ||
		a.Path != "/etc/ssh/sshd_config.d/50-ostoya.conf" || !a.Existed || !res.Deadline.Equal(a.RollbackDeadline) {
		t.Fatalf("applied = %+v", a)
	}
	for _, s := range f.sim.script.Sessions() {
		if !s.Closed() {
			t.Fatalf("session %d left open", s.N)
		}
	}
	got := f.actions()
	wantActions := []string{
		"begin  ok", "connect a:22 ok",
		"backup a:22/sshd ok", "arm a:22/sshd ok", "stage a:22/sshd ok", "validate a:22/sshd ok", "reload a:22/sshd ok",
		"health a:22/sshd ok", "canary a:22 ok", "connect b:22 ok",
		"backup b:22/sshd ok", "arm b:22/sshd ok", "stage b:22/sshd ok", "validate b:22/sshd ok", "reload b:22/sshd ok",
		"health b:22/sshd ok", "end  ok",
	}
	if !slices.Equal(got, wantActions) {
		t.Fatalf("audit = %q\nwant    %q", got, wantActions)
	}
	for _, e := range f.entries() {
		if e.Data["apply_id"] != string(res.ID) {
			t.Fatalf("entry %s without the apply id", e.Action)
		}
	}
}

// Invariant 3 and 4: the dead man's switch is armed before any byte is
// written, and stage carries the content only on standard input.
func TestArmComesBeforeAnyWrite(t *testing.T) {
	f := newFixture(t, "a")
	if _, err := f.apply(); err != nil {
		t.Fatal(err)
	}
	calls := f.sim.script.Calls()
	arm, stage := -1, -1
	for i, c := range calls {
		switch c.Command.Args[0] {
		case VerbArm:
			arm = i
			if c.Command.Args[3] != "300" {
				t.Fatalf("arm seconds = %s", c.Command.Args[3])
			}
		case VerbStage:
			stage = i
			if !bytes.Contains(c.Command.Stdin, []byte(contentMarker)) || strings.Contains(c.Command.String(), contentMarker) {
				t.Fatal("content is not passed on standard input only")
			}
		}
	}
	if arm < 0 || stage < 0 || arm > stage {
		t.Fatalf("arm at %d, stage at %d: arm must come first", arm, stage)
	}
}

func TestArmFailureWritesNothing(t *testing.T) {
	f := newFixture(t, "a")
	f.sim.fail("a:22", VerbArm, fault{exit: HelperOther})
	_, err := f.apply()
	if !errors.Is(err, ErrRolledBack) {
		t.Fatalf("error = %v, want ErrRolledBack", err)
	}
	if slices.Contains(f.sim.verbs("a:22"), "stage sshd") {
		t.Fatal("stage ran without an armed timer")
	}
}

// Invariant 3: every failure point rolls back every host touched, and the
// hosts after a failing canary are never contacted.
func TestRollbackAtEveryFailurePoint(t *testing.T) {
	type point struct {
		name  string
		host  string
		setup func(*fixture)
	}
	var points []point
	for _, h := range []string{"a:22", "b:22"} {
		for _, verb := range []string{VerbBackup, VerbArm, VerbStage, VerbValidate, VerbReload} {
			exit := HelperOther
			if verb == VerbValidate || verb == VerbReload {
				exit = HelperRestored
			}
			points = append(points, point{h + " " + verb, h, func(f *fixture) { f.sim.fail(h, verb, fault{exit: exit}) }})
		}
		points = append(points,
			point{h + " stage digest", h, func(f *fixture) { f.sim.fail(h, VerbStage, fault{staged: strings.Repeat("c", 64)}) }},
			point{h + " status", h, func(f *fixture) { f.sim.fail(h, VerbStatus, fault{status: StateFailed}) }},
			point{h + " verify", h, func(f *fixture) { f.plugin.fail[h] = errors.New("handshake failed") }},
		)
	}
	for _, p := range points {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, "a", "b")
			p.setup(f)
			res, err := f.apply()
			if !errors.Is(err, ErrRolledBack) || res.Outcome != OutcomeRolledBack {
				t.Fatalf("error = %v, outcome %s: want a rollback", err, res.Outcome)
			}
			for _, h := range []string{"a:22", "b:22"} {
				// "" means the host was never contacted.
				if st := f.sim.state(h, ServiceSSHD); st != "" && st != StateRolledBack {
					t.Fatalf("%s left in state %s", h, st)
				}
				if f.sim.state(h, ServiceSSHD) != "" && !slices.Contains(f.sim.verbs(h), "rollback sshd") {
					t.Fatalf("%s was not rolled back", h)
				}
			}
			if p.host == "a:22" && len(f.sim.verbs("b:22")) != 0 {
				t.Fatal("a host after the failing canary was contacted")
			}
			if p.host == "b:22" && !slices.Contains(f.sim.verbs("a:22"), "rollback sshd") {
				t.Fatal("the canary was not rolled back after a later host failed")
			}
			acts := f.actions()
			if last := acts[len(acts)-1]; last != "end  failed" {
				t.Fatalf("last audit entry = %q", last)
			}
		})
	}
}

func TestCanaryGoesFirstAndGatesTheRest(t *testing.T) {
	f := newFixture(t, "a", "b", "c")
	f.plugin.fail["b:22"] = errors.New("no hybrid group")
	_, err := f.engine.Apply(context.Background(), f.targets, "b:22")
	if !errors.Is(err, ErrRolledBack) {
		t.Fatalf("error = %v", err)
	}
	for _, s := range f.sim.script.Sessions() {
		if s.Host.ID != "b:22" {
			t.Fatalf("host %s was contacted although the canary failed", s.Host.ID)
		}
	}
	if f.sim.state("b:22", ServiceSSHD) != StateRolledBack {
		t.Fatal("canary not rolled back")
	}
}

func TestUnknownCanaryIsRefusedBeforeAnyConnection(t *testing.T) {
	f := newFixture(t, "a")
	if _, err := f.engine.Apply(context.Background(), f.targets, "z:22"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("error = %v", err)
	}
	if len(f.sim.script.Sessions()) != 0 {
		t.Fatal("a host was contacted")
	}
}

// SPEC section 9: the current session must stay open until a new one is
// confirmed.
func TestOriginalSessionStaysOpenDuringVerify(t *testing.T) {
	f := newFixture(t, "a")
	verified := false
	f.plugin.verify = func(h transport.Host) {
		var original, fresh bool
		for _, s := range f.sim.script.Sessions() {
			if s.Host.ID != h.ID {
				continue
			}
			if s.N == 1 {
				original = !s.Closed()
			} else if !s.Closed() {
				fresh = true
			}
		}
		if !original {
			t.Error("original session closed before the health check")
		}
		if !fresh {
			t.Error("health check without a new connection")
		}
		verified = true
	}
	if _, err := f.apply(); err != nil {
		t.Fatal(err)
	}
	if !verified {
		t.Fatal("Verify did not run")
	}
	for _, c := range f.sim.script.Calls() {
		if c.Command.Args[0] == VerbStatus && c.Session == 1 {
			t.Fatal("status ran over the original session, not a new connection")
		}
	}
}

func TestLostOriginalSessionFailsHealth(t *testing.T) {
	f := newFixture(t, "a")
	f.plugin.verify = func(transport.Host) { f.sim.session(1).Drop() }
	_, err := f.apply()
	if !errors.Is(err, ErrRolledBack) || !errors.Is(err, ErrHealth) {
		t.Fatalf("error = %v", err)
	}
	if f.sim.state("a:22", ServiceSSHD) != StateRolledBack {
		t.Fatal("not rolled back over a new connection")
	}
}

func TestDroppedSessionRollsBackOverNewConnection(t *testing.T) {
	f := newFixture(t, "a")
	f.sim.fail("a:22", VerbValidate, fault{drop: true})
	_, err := f.apply()
	if !errors.Is(err, ErrRolledBack) || !errors.Is(err, ErrUnreachable) {
		t.Fatalf("error = %v", err)
	}
	var rollbackSession int
	for _, c := range f.sim.script.Calls() {
		if c.Command.Args[0] == VerbRollback {
			rollbackSession = c.Session
		}
	}
	if rollbackSession <= 1 || f.sim.state("a:22", ServiceSSHD) != StateRolledBack {
		t.Fatalf("rollback on session %d, state %s", rollbackSession, f.sim.state("a:22", ServiceSSHD))
	}
}

// Invariant 4: with the host unreachable, the rollback is left to the timer
// on the host and reported as such.
func TestUnreachableHostLeavesRollbackToTimer(t *testing.T) {
	f := newFixture(t, "a")
	f.sim.fail("a:22", VerbReload, fault{drop: true, down: true})
	res, err := f.apply()
	if !errors.Is(err, ErrTimerPending) || res.Outcome != OutcomeTimerPending {
		t.Fatalf("error = %v, outcome %s", err, res.Outcome)
	}
	if !slices.Equal(res.Pending, []string{"a:22/sshd"}) {
		t.Fatalf("pending = %v", res.Pending)
	}
	if !slices.Contains(f.actions(), "timer-pending a:22/sshd failed") {
		t.Fatalf("audit = %v", f.actions())
	}
	for _, e := range f.entries() {
		if e.Action == ActionPrefix+"timer-pending" && (e.Data["deadline"] == "" || e.Data["timer"] != "detached") {
			t.Fatalf("timer-pending entry = %v", e.Data)
		}
	}
}

func TestConnectFailureChangesNothing(t *testing.T) {
	f := newFixture(t, "a")
	f.sim.down["a:22"] = true
	res, err := f.apply()
	if err == nil || errors.Is(err, ErrRolledBack) || errors.Is(err, ErrTimerPending) || res.Outcome != OutcomeFailed {
		t.Fatalf("error = %v, outcome %s", err, res.Outcome)
	}
}

// Invariant 2 and 6: neither the audit log nor errors carry file content or
// helper output.
func TestNoContentInAuditOrErrors(t *testing.T) {
	for _, verb := range []string{VerbValidate, VerbReload, VerbStatus} {
		t.Run(verb, func(t *testing.T) {
			f := newFixture(t, "a")
			f.sim.fail("a:22", verb, fault{exit: HelperRestored})
			_, err := f.apply()
			if err == nil {
				t.Fatal("no error")
			}
			for _, m := range []string{stderrMarker, contentMarker, "PRIVATE KEY", "KexAlgorithms"} {
				if strings.Contains(err.Error(), m) {
					t.Fatalf("error %q contains %q", err, m)
				}
				if bytes.Contains(f.logBytes(), []byte(m)) {
					t.Fatalf("audit log contains %q", m)
				}
			}
		})
	}
}

// Invariant 6 and AGENTS.md: an audit failure stops the transaction and the
// host is rolled back.
func TestAuditFailureFailsClosed(t *testing.T) {
	for _, action := range []string{"arm", "stage", "reload", "health", "end"} {
		t.Run(action, func(t *testing.T) {
			f := newFixture(t, "a")
			f.engine.Audit = failingRecorder{Recorder: f.writer, action: action}
			_, err := f.apply()
			if !errors.Is(err, ErrRolledBack) {
				t.Fatalf("error = %v, want ErrRolledBack", err)
			}
			if st := f.sim.state("a:22", ServiceSSHD); st != StateRolledBack {
				t.Fatalf("state = %s", st)
			}
			verbs := f.sim.verbs("a:22")
			if action == "arm" && slices.Contains(verbs, "stage sshd") {
				t.Fatal("staged after the arm step could not be audited")
			}
		})
	}
	t.Run("begin", func(t *testing.T) {
		f := newFixture(t, "a")
		f.engine.Audit = failingRecorder{Recorder: f.writer, action: "begin"}
		if _, err := f.apply(); err == nil {
			t.Fatal("no error")
		}
		if len(f.sim.script.Sessions()) != 0 {
			t.Fatal("a host was contacted without an audit entry")
		}
	})
}

func TestPluginMustDeployThroughTheEngine(t *testing.T) {
	f := newFixture(t, "a")
	f.plugin.skip = true
	if _, err := f.apply(); !errors.Is(err, ErrNotDeployed) {
		t.Fatalf("error = %v", err)
	}
}

func TestDeployAndRestoreOutsideATransaction(t *testing.T) {
	e := &Engine{}
	h := host("a")
	if _, err := e.Deploy(context.Background(), h, change(h, ServiceSSHD)); !errors.Is(err, ErrNoRun) {
		t.Fatalf("Deploy: %v", err)
	}
	if err := e.Restore(context.Background(), h, Applied{}); !errors.Is(err, ErrNoRun) {
		t.Fatalf("Restore: %v", err)
	}
}

func TestTimeBudgetStopsBeforeTheNextHost(t *testing.T) {
	f := newFixture(t, "a", "b")
	f.engine.Now = func() time.Time {
		return simNow.Add(4 * time.Minute) // only 1 of 5 minutes left
	}
	_, err := f.apply()
	if !errors.Is(err, ErrTimeBudget) || !errors.Is(err, ErrRolledBack) {
		t.Fatalf("error = %v", err)
	}
	if len(f.sim.verbs("b:22")) != 0 {
		t.Fatal("next host contacted without time to confirm it")
	}
}

func TestRequestValidation(t *testing.T) {
	h := host("a")
	p := &fakePlugin{}
	bad := map[string]func(*plan.Change){
		"wireguard":    func(c *plan.Change) { c.Service = "wireguard"; c.Path = "" },
		"foreign path": func(c *plan.Change) { c.Path = "/etc/ssh/sshd_config" },
		"other host":   func(c *plan.Change) { c.HostID = "b:22" },
		"empty":        func(c *plan.Change) { c.After = nil },
		"oversized":    func(c *plan.Change) { c.After = make([]byte, transport.MaxInput+1) },
		"no change id": func(c *plan.Change) { c.ID = "" },
		"service path": func(c *plan.Change) { c.Service = ServiceNginx },
	}
	for name, edit := range bad {
		c := change(h, ServiceSSHD)
		edit(&c)
		_, err := checkTargets([]Target{{Host: h, Units: []Unit{{Change: c, Plugin: p}}}}, "")
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: error = %v", name, err)
		}
	}
	good := change(h, ServiceSSHD)
	if _, err := checkTargets([]Target{{Host: h, Units: []Unit{{Change: good, Plugin: p}}}, {Host: h, Units: []Unit{{Change: good, Plugin: p}}}}, ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("duplicate host: %v", err)
	}
	for _, d := range []time.Duration{time.Second, 2 * time.Hour, 1500 * time.Millisecond} {
		e := &Engine{RollbackAfter: d}
		if _, err := e.rollbackAfter(); !errors.Is(err, ErrInvalid) {
			t.Errorf("rollback after %s accepted", d)
		}
	}
}

func TestParseStatusRejectsBadOutput(t *testing.T) {
	id, _ := NewID()
	ok := `{"tx":"` + string(id) + `","service":"sshd","state":"armed","deadline":"2026-12-04T12:05:00Z","timer":"systemd","backup_sha256":"","existed":false,"staged_sha256":"","code":""}`
	if _, err := parseStatus([]byte(ok+"\n"), id, "sshd"); err != nil {
		t.Fatalf("valid line refused: %v", err)
	}
	other, _ := NewID()
	for name, out := range map[string]string{
		"no newline":    ok,
		"two lines":     ok + "\n" + ok + "\n",
		"other tx":      strings.Replace(ok, string(id), string(other), 1) + "\n",
		"other service": strings.Replace(ok, `"sshd"`, `"nginx"`, 1) + "\n",
		"bad state":     strings.Replace(ok, `"armed"`, `"pwned"`, 1) + "\n",
		"bad timer":     strings.Replace(ok, `"systemd"`, `"cron"`, 1) + "\n",
		"bad deadline":  strings.Replace(ok, `2026-12-04T12:05:00Z`, `soon`, 1) + "\n",
		"bad digest":    strings.Replace(ok, `"backup_sha256":""`, `"backup_sha256":"xyz"`, 1) + "\n",
		"free text":     strings.Replace(ok, `"code":""`, `"code":"KexAlgorithms foo"`, 1) + "\n",
		"too long":      strings.Replace(ok, `"code":""`, `"pad":"`+strings.Repeat("a", maxHelperOutput)+`","code":""`, 1) + "\n",
		"trailing data": ok + " {}\n",
	} {
		if _, err := parseStatus([]byte(out), id, "sshd"); !errors.Is(err, ErrHelperOutput) {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestHelperErrorNamesNoOutput(t *testing.T) {
	f := newFixture(t, "a")
	f.sim.fail("a:22", VerbValidate, fault{exit: HelperRestored})
	_, err := f.apply()
	var herr *HelperError
	if !errors.As(err, &herr) || herr.Verb != VerbValidate || herr.Exit != HelperRestored || herr.Code != "code-3" {
		t.Fatalf("error = %v", err)
	}
}

func TestLoadConfirmAndRefuseSecondConfirm(t *testing.T) {
	f := newFixture(t, "a", "b")
	res, err := f.apply()
	if err != nil {
		t.Fatal(err)
	}
	rec := f.record(res.ID)
	if rec.Outcome != OutcomeArmed || len(rec.Hosts) != 2 || len(rec.Applied) != 2 {
		t.Fatalf("record = %+v", rec)
	}
	if rec.Hosts[0] != host("a") || rec.Applied[1].AfterSHA256 != res.Applied[1].AfterSHA256 ||
		!rec.Applied[0].RollbackDeadline.Equal(res.Applied[0].RollbackDeadline) || rec.Applied[0].Timer != "detached" {
		t.Fatalf("record = %+v\nresult = %+v", rec, res)
	}
	before := len(f.sim.script.Sessions())
	cres, err := f.engine.Confirm(context.Background(), rec)
	if err != nil || cres.Outcome != OutcomeConfirmed {
		t.Fatalf("Confirm = %+v, %v", cres, err)
	}
	for _, h := range []string{"a:22", "b:22"} {
		if f.sim.state(h, ServiceSSHD) != StateConfirmed {
			t.Fatalf("%s not confirmed", h)
		}
	}
	for _, c := range f.sim.script.Calls() {
		if c.Command.Args[0] == VerbConfirm && c.Session <= before {
			t.Fatal("confirm did not use a new connection")
		}
	}
	if _, err := f.engine.Confirm(context.Background(), f.record(res.ID)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("second confirm: %v", err)
	}
}

func TestConfirmRollsBackEverythingIfOneHostFails(t *testing.T) {
	f := newFixture(t, "a", "b")
	res, err := f.apply()
	if err != nil {
		t.Fatal(err)
	}
	f.sim.fail("b:22", VerbConfirm, fault{exit: HelperExpired})
	cres, err := f.engine.Confirm(context.Background(), f.record(res.ID))
	if !errors.Is(err, ErrRolledBack) || cres.Outcome != OutcomeRolledBack {
		t.Fatalf("Confirm = %+v, %v", cres, err)
	}
	if f.sim.state("a:22", ServiceSSHD) != StateRolledBack {
		t.Fatal("the confirmed host was not rolled back with the rest")
	}
}

func TestConfirmChecksStateBeforeConfirming(t *testing.T) {
	f := newFixture(t, "a", "b")
	res, err := f.apply()
	if err != nil {
		t.Fatal(err)
	}
	f.sim.fail("b:22", VerbStatus, fault{status: StateRolledBack, nth: 1})
	if _, err := f.engine.Confirm(context.Background(), f.record(res.ID)); !errors.Is(err, ErrRolledBack) {
		t.Fatalf("error = %v", err)
	}
	if slices.Contains(f.sim.verbs("a:22"), "confirm sshd") {
		t.Fatal("a host was confirmed before every host was checked")
	}
}

func TestRollbackCommand(t *testing.T) {
	f := newFixture(t, "a", "b")
	res, err := f.apply()
	if err != nil {
		t.Fatal(err)
	}
	rres, err := f.engine.Rollback(context.Background(), f.record(res.ID))
	if err != nil || rres.Outcome != OutcomeRolledBack {
		t.Fatalf("Rollback = %+v, %v", rres, err)
	}
	for _, h := range []string{"a:22", "b:22"} {
		if f.sim.state(h, ServiceSSHD) != StateRolledBack {
			t.Fatalf("%s not rolled back", h)
		}
	}
	if f.record(res.ID).Outcome != OutcomeRolledBack {
		t.Fatal("outcome not recorded")
	}
	if _, err := f.engine.Confirm(context.Background(), f.record(res.ID)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("confirm after rollback: %v", err)
	}
}

func TestRollbackCommandWithHostDown(t *testing.T) {
	f := newFixture(t, "a")
	res, err := f.apply()
	if err != nil {
		t.Fatal(err)
	}
	f.sim.down["a:22"] = true
	if _, err := f.engine.Rollback(context.Background(), f.record(res.ID)); !errors.Is(err, ErrTimerPending) {
		t.Fatalf("error = %v", err)
	}
}

func TestLoadUnknownApplyAndUntrustedLog(t *testing.T) {
	f := newFixture(t, "a")
	res, err := f.apply()
	if err != nil {
		t.Fatal(err)
	}
	id, _ := NewID()
	trusted := []signing.PublicKey{f.key.Public()}
	if _, err := Load(context.Background(), f.log, "", trusted, id); !errors.Is(err, ErrUnknownApply) {
		t.Fatalf("unknown id: %v", err)
	}
	other, err := signing.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Load(context.Background(), f.log, "", []signing.PublicKey{other.Public()}, res.ID); err == nil {
		t.Fatal("log signed by another key accepted")
	}
}
