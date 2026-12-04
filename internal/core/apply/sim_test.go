package apply

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/audit"
	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/signing"
	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/core/transport/transporttest"
)

// Markers that must never leave the host side: the helper prints the first
// on standard error, the second is part of the deployed content.
const (
	stderrMarker  = "-----BEGIN OPENSSH PRIVATE KEY----- stderr-marker"
	contentMarker = "content-marker-7f3a"
)

var simNow = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

// svc is the helper's state for one service on one host.
type svc struct {
	state, staged, deadline, timer, backup string
	existed                                bool
}

// fault makes one verb on one host fail.
type fault struct {
	exit int
	// drop loses the connection the verb runs on, so the verb never answers.
	drop bool
	// down makes the host unreachable for new connections from then on.
	down bool
	// staged overrides the digest stage reports.
	staged string
	// status overrides the state status reports.
	status string
	// nth applies the fault to the nth call of the verb on the host (0: first).
	nth int
}

// sim is a scripted ostoya-apply on several hosts behind one Script.
type sim struct {
	t      *testing.T
	script *transporttest.Script

	mu     sync.Mutex
	hosts  map[string]map[string]*svc
	faults map[string]fault // key: host + " " + verb
	counts map[string]int
	down   map[string]bool
	log    []string // host verb service session
}

func newSim(t *testing.T) *sim {
	s := &sim{
		t:      t,
		hosts:  map[string]map[string]*svc{},
		faults: map[string]fault{},
		counts: map[string]int{},
		down:   map[string]bool{},
	}
	s.script = &transporttest.Script{
		Handle: s.handle,
		OnOpen: func(h transport.Host) error {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.down[h.ID] {
				return errors.New("connection refused")
			}
			return nil
		},
	}
	return s
}

func (s *sim) fail(host, verb string, f fault) { s.faults[host+" "+verb] = f }

func (s *sim) state(host, service string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.hosts[host][service]; ok {
		return v.state
	}
	return ""
}

// verbs returns "verb service" for each helper call on host, in order.
func (s *sim) verbs(host string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, l := range s.log {
		f := strings.Fields(l)
		if f[0] == host {
			out = append(out, f[1]+" "+f[2])
		}
	}
	return out
}

func (s *sim) session(n int) *transporttest.Session {
	for _, x := range s.script.Sessions() {
		if x.N == n {
			return x
		}
	}
	return nil
}

func (s *sim) handle(h transport.Host, n int, c transport.Command) (transport.Result, error) {
	t := s.t
	if c.Path != HelperPath || !c.Sudo || len(c.Args) < 3 || len(c.Args) > 4 {
		t.Errorf("unexpected command %s", c.String())
		return transport.Result{ExitCode: 2}, nil
	}
	verb, service, tx := c.Args[0], c.Args[1], c.Args[2]
	arg := ""
	if len(c.Args) == 4 {
		arg = c.Args[3]
	}
	if _, err := ParseID(tx); err != nil {
		t.Errorf("malformed tx %q", tx)
	}
	if verb != VerbStage && c.Stdin != nil {
		t.Errorf("%s got standard input", verb)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.log = append(s.log, fmt.Sprintf("%s %s %s %d", h.ID, verb, service, n))
	key := h.ID + " " + verb
	f, faulty := s.faults[key]
	if faulty && f.nth != s.counts[key] {
		faulty = false
	}
	s.counts[key]++
	if s.hosts[h.ID] == nil {
		s.hosts[h.ID] = map[string]*svc{}
	}
	v := s.hosts[h.ID][service]
	if v == nil {
		v = &svc{}
		s.hosts[h.ID][service] = v
	}
	if faulty && f.down {
		s.down[h.ID] = true
	}
	if faulty && f.drop {
		s.mu.Unlock()
		s.session(n).Drop()
		s.mu.Lock()
		return transport.Result{}, transporttest.ErrDropped
	}

	exit := 0
	switch verb {
	case VerbBackup:
		v.state, v.existed, v.backup = StateBackedUp, true, strings.Repeat("b", 64)
	case VerbArm:
		secs, err := strconv.Atoi(arg)
		if err != nil || v.state != StateBackedUp {
			exit = HelperMismatch
			break
		}
		v.state, v.timer = StateArmed, "detached"
		v.deadline = simNow.Add(time.Duration(secs) * time.Second).Format(time.RFC3339)
	case VerbStage:
		sum := sha256.Sum256(c.Stdin)
		if v.state != StateArmed || hex.EncodeToString(sum[:]) != arg {
			exit = HelperMismatch
			break
		}
		v.state, v.staged = StateStaged, arg
		if faulty && f.staged != "" {
			v.staged = f.staged
		}
	case VerbValidate:
		v.state = StateValidated
	case VerbReload:
		v.state = StateReloaded
	case VerbStatus:
		if faulty && f.status != "" {
			v.state = f.status
		}
	case VerbConfirm:
		v.state = StateConfirmed
	case VerbRollback:
		v.state = StateRolledBack
	default:
		exit = HelperUsage
	}
	if faulty && f.exit != 0 {
		exit = f.exit
		if exit == HelperRestored {
			v.state = StateRolledBack
		}
	}
	line, err := json.Marshal(Status{
		TX: tx, Service: service, State: v.state, Deadline: v.deadline, Timer: v.timer,
		BackupSHA256: v.backup, Existed: v.existed, StagedSHA256: v.staged, Code: codeFor(exit),
	})
	if err != nil {
		t.Fatal(err)
	}
	return transport.Result{Stdout: append(line, '\n'), Stderr: []byte(stderrMarker), ExitCode: exit}, nil
}

func codeFor(exit int) string {
	if exit == 0 {
		return ""
	}
	return "code-" + strconv.Itoa(exit)
}

// fakePlugin deploys through its Deployer like a real plugin and checks
// health over a connection of its own.
type fakePlugin struct {
	d       Deployer
	sim     *sim
	skip    bool
	fail    map[string]error
	verify  func(h transport.Host)
	mu      sync.Mutex
	checked []string
}

func (p *fakePlugin) Apply(ctx context.Context, h transport.Host, c plan.Change) (Applied, error) {
	if p.skip {
		return Applied{}, nil
	}
	return p.d.Deploy(ctx, h, c)
}

func (p *fakePlugin) Verify(ctx context.Context, h transport.Host, c plan.Change) error {
	if p.verify != nil {
		p.verify(h)
	}
	x, err := p.sim.script.Open(ctx, h)
	if err != nil {
		return err
	}
	defer func() { _ = x.Close() }()
	p.mu.Lock()
	p.checked = append(p.checked, h.ID+" "+c.Service)
	p.mu.Unlock()
	if err := p.fail[h.ID]; err != nil {
		return err
	}
	return nil
}

// failingRecorder fails the append of one action.
type failingRecorder struct {
	Recorder
	action string
}

func (f failingRecorder) Append(ctx context.Context, ev audit.Event) (audit.Entry, error) {
	if ev.Action == ActionPrefix+f.action {
		return audit.Entry{}, errors.New("disk full")
	}
	return f.Recorder.Append(ctx, ev)
}

type fixture struct {
	t       *testing.T
	sim     *sim
	engine  *Engine
	plugin  *fakePlugin
	log     string
	key     *signing.PrivateKey
	writer  *audit.Writer
	targets []Target
}

func host(name string) transport.Host {
	return transport.Host{ID: name + ":22", Address: name, Port: 22, User: "ostoya"}
}

func change(h transport.Host, service string) plan.Change {
	path, _ := ManagedPath(service)
	return plan.Change{
		ID: h.ID + "/" + service, HostID: h.ID, Service: service, Path: path, Exists: true,
		Before: []byte("# old\n"),
		After:  []byte("# Managed by Ostoya; " + contentMarker + "\nKexAlgorithms mlkem768x25519-sha256\n"),
	}
}

// newFixture builds an engine with a real signed audit log over the given
// hosts, each with an sshd change.
func newFixture(t *testing.T, names ...string) *fixture {
	t.Helper()
	key, err := signing.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, sim: newSim(t), key: key, log: filepath.Join(t.TempDir(), "audit.jsonl")}
	f.writer, err = audit.Open(context.Background(), f.log, key, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.writer.Close() })
	f.engine = &Engine{Conn: f.sim.script, Audit: f.writer, Now: func() time.Time { return simNow }, StepTimeout: 5 * time.Second}
	f.plugin = &fakePlugin{d: f.engine, sim: f.sim, fail: map[string]error{}}
	for _, n := range names {
		h := host(n)
		f.targets = append(f.targets, Target{Host: h, Units: []Unit{{Change: change(h, ServiceSSHD), Plugin: f.plugin}}})
	}
	return f
}

func (f *fixture) apply() (Result, error) {
	f.t.Helper()
	return f.engine.Apply(context.Background(), f.targets, "")
}

// entries returns the verified audit entries.
func (f *fixture) entries() []audit.Entry {
	f.t.Helper()
	var out []audit.Entry
	if _, err := audit.Scan(context.Background(), f.log, audit.HeadPathFor(f.log), []signing.PublicKey{f.key.Public()}, func(e audit.Entry) error {
		out = append(out, e)
		return nil
	}); err != nil {
		f.t.Fatalf("audit log does not verify: %v", err)
	}
	return out
}

// actions returns "step target result" for each audit entry.
func (f *fixture) actions() []string {
	var out []string
	for _, e := range f.entries() {
		out = append(out, strings.TrimPrefix(e.Action, ActionPrefix)+" "+e.Target+" "+e.Data["result"])
	}
	return out
}

func (f *fixture) logBytes() []byte {
	f.t.Helper()
	b, err := os.ReadFile(f.log)
	if err != nil {
		f.t.Fatal(err)
	}
	return b
}

func (f *fixture) record(id ID) Record {
	f.t.Helper()
	rec, err := Load(context.Background(), f.log, audit.HeadPathFor(f.log), []signing.PublicKey{f.key.Public()}, id)
	if err != nil {
		f.t.Fatal(err)
	}
	return rec
}
