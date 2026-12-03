package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kvmyk/ostoya/internal/core/audit"
	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/core/signing"
	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/policies"
)

// All keys are generated when the tests run. Nothing is committed.
func testKey(t *testing.T) *signing.PrivateKey {
	t.Helper()
	k, err := signing.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testVerifier(t *testing.T, m int, keys ...*signing.PrivateKey) *signing.Verifier {
	t.Helper()
	var pubs []signing.PublicKey
	for _, k := range keys {
		pubs = append(pubs, k.Public())
	}
	v, err := signing.NewVerifier(signing.PurposeProfileStable, m, pubs)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// profileDoc is the unsigned baseline source, changed by edit.
func profileDoc(t *testing.T, edit func(*policy.Profile)) []byte {
	t.Helper()
	b, err := os.ReadFile("../../policies/baseline-2026.json")
	if err != nil {
		t.Fatal(err)
	}
	var p policy.Profile
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(&p)
	}
	out, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func weaker(p *policy.Profile) {
	p.Metadata.Version = 2
	p.Spec.MinimumLevel = 1
	p.Spec.SSH.Kex = []string{"curve25519-sha256"}
}

type envelopeFile struct {
	V          int                 `json:"v"`
	Payload    []byte              `json:"payload"`
	Signatures []signing.Signature `json:"signatures"`
}

func envelopeBytes(t *testing.T, payload []byte, sigs ...signing.Signature) []byte {
	t.Helper()
	b, err := json.Marshal(envelopeFile{V: 1, Payload: payload, Signatures: append([]signing.Signature{}, sigs...)})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func signatureFor(t *testing.T, k *signing.PrivateKey, purpose string, payload []byte) signing.Signature {
	t.Helper()
	s, err := k.Sign(purpose, payload)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// planFixture is a maintainer key, an audit key and the calls made by "crypto
// plan" runs.
type planFixture struct {
	t          *testing.T
	dir        string
	maintainer *signing.PrivateKey
	auditKey   *signing.PrivateKey
	deps       planDeps
	inspected  []transport.Host
	planned    int
	prompts    []string
}

func newPlanFixture(t *testing.T) *planFixture {
	t.Helper()
	// policy.Accept verifies an embedded baseline with the same verifier as
	// the candidate, which the keys generated here cannot satisfy. There is
	// deliberately no way to remove the baseline (docs/adr/0009).
	if _, ok := policies.BaselineProfile(); ok {
		t.Fatal("a baseline profile is embedded: these tests need a decision on how to accept test keys, see docs/adr/0009")
	}
	f := &planFixture{t: t, dir: t.TempDir(), maintainer: testKey(t), auditKey: testKey(t)}
	if err := signing.WriteKeyFile(f.path("audit.key"), f.auditKey); err != nil {
		t.Fatal(err)
	}
	v := testVerifier(t, 1, f.maintainer)
	f.deps = planDeps{
		verifier: func() (*signing.Verifier, error) { return v, nil },
		confirm: func(prompt string) (string, error) {
			f.prompts = append(f.prompts, prompt)
			return "", errors.New("unexpected confirmation prompt")
		},
		inspector: fakeInspector(func(ctx context.Context, h transport.Host, _ credentials) ([]inventory.State, error) {
			if _, ok := ctx.Deadline(); !ok {
				t.Error("inspection without a deadline")
			}
			f.inspected = append(f.inspected, h)
			return []inventory.State{{HostID: h.ID, Service: "sshd"}}, nil
		}),
		planner: func(context.Context, policy.Verified, []inventory.State) (planResult, error) {
			f.planned++
			return planResult{diff: []byte("--- a\n+++ b\n")}, nil
		},
	}
	return f
}

func (f *planFixture) path(name string) string { return filepath.Join(f.dir, name) }

func (f *planFixture) file(name string, data []byte) string {
	f.t.Helper()
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := root.WriteFile(name, data, 0o600); err != nil {
		f.t.Fatal(err)
	}
	return f.path(name)
}

// signed writes a profile signed by the maintainer key.
func (f *planFixture) signed(name string, edit func(*policy.Profile)) string {
	f.t.Helper()
	b, err := policy.NewEnvelope(profileDoc(f.t, edit), f.maintainer)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.file(name, b)
}

func (f *planFixture) args(profile string, extra ...string) []string {
	return append([]string{
		"--profile", profile, "--inspect", "ostoya@host-a", "--identity", "id", "--known-hosts", "kh",
		"--audit-log", f.path("audit.jsonl"), "--audit-key", f.path("audit.key"),
	}, extra...)
}

func (f *planFixture) run(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = runPlan(context.Background(), f.deps, args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// refused checks a run that must end before any host is contacted.
func (f *planFixture) refused(want int, wantStderr string, args ...string) {
	f.t.Helper()
	code, stdout, stderr := f.run(args...)
	if code != want || stdout != "" || !strings.Contains(stderr, wantStderr) {
		f.t.Errorf("exit %d, stdout %q, stderr %q; want exit %d, empty stdout, stderr with %q",
			code, stdout, stderr, want, wantStderr)
	}
	if len(f.inspected) != 0 || f.planned != 0 {
		f.t.Errorf("refused run contacted %d hosts and planned %d times", len(f.inspected), f.planned)
	}
}

func (f *planFixture) current(ctx context.Context) *policy.Record {
	f.t.Helper()
	r, err := policy.Current(ctx, f.path("audit.jsonl"), "", []signing.PublicKey{f.auditKey.Public()})
	if err != nil {
		f.t.Fatal(err)
	}
	if r == nil {
		f.t.Fatal("no accepted profile")
	}
	return r
}

// accept makes the unchanged baseline source the accepted profile.
func (f *planFixture) accept(extra ...string) {
	f.t.Helper()
	if code, _, stderr := f.run(f.args(f.signed("base.json", nil), extra...)...); code != 0 {
		f.t.Fatalf("accept baseline: exit %d: %s", code, stderr)
	}
	f.inspected, f.planned = nil, 0
}

func TestPlanRejectsBadlySignedProfiles(t *testing.T) {
	type build func(*testing.T, *planFixture, []byte) []byte
	tests := map[string]build{
		"unsigned":     func(t *testing.T, _ *planFixture, p []byte) []byte { return envelopeBytes(t, p) },
		"garbled":      func(*testing.T, *planFixture, []byte) []byte { return []byte("\x00not a profile") },
		"bare profile": func(_ *testing.T, _ *planFixture, p []byte) []byte { return p },
		"flipped payload byte": func(t *testing.T, f *planFixture, p []byte) []byte {
			sig := signatureFor(t, f.maintainer, signing.PurposeProfileStable, p)
			changed := bytes.Clone(p)
			changed[len(changed)/2] ^= 1
			return envelopeBytes(t, changed, sig)
		},
		"wrong key": func(t *testing.T, _ *planFixture, p []byte) []byte {
			return envelopeBytes(t, p, signatureFor(t, testKey(t), signing.PurposeProfileStable, p))
		},
		"fast channel purpose": func(t *testing.T, f *planFixture, p []byte) []byte {
			return envelopeBytes(t, p, signatureFor(t, f.maintainer, "content-fast", p))
		},
		"audit purpose": func(t *testing.T, f *planFixture, p []byte) []byte {
			return envelopeBytes(t, p, signatureFor(t, f.maintainer, "audit", p))
		},
		"below threshold": func(t *testing.T, f *planFixture, p []byte) []byte {
			v := testVerifier(t, 2, f.maintainer, testKey(t))
			f.deps.verifier = func() (*signing.Verifier, error) { return v, nil }
			return envelopeBytes(t, p, signatureFor(t, f.maintainer, signing.PurposeProfileStable, p))
		},
	}
	for name, make := range tests {
		t.Run(name, func(t *testing.T) {
			f := newPlanFixture(t)
			payload, err := policy.Canonicalize(profileDoc(t, nil))
			if err != nil {
				t.Fatal(err)
			}
			profile := f.file("profile.json", make(t, f, payload))
			// --allow-downgrade never overrides a signature or format error.
			f.refused(3, "profile rejected", f.args(profile)...)
			f.refused(3, "profile rejected", f.args(profile, "--allow-downgrade")...)
			if len(f.prompts) != 0 {
				t.Error("asked to confirm a profile that did not verify")
			}
			if _, err := os.Stat(f.path("audit.jsonl")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("audit log touched for a rejected profile: %v", err)
			}
		})
	}
}

// The released binary trusts only embedded maintainer keys, and there are
// none yet.
func TestPlanDefaultDepsRejectTestSignedProfile(t *testing.T) {
	f := newPlanFixture(t)
	args := append([]string{"crypto", "plan"}, f.args(f.signed("profile.json", nil))...)
	var stdout, stderr bytes.Buffer
	if code := run(args, &stdout, &stderr); code != 3 || stdout.Len() != 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "no trusted profile signing keys") {
		t.Errorf("stderr %q", stderr.String())
	}
}

func TestPlanUsage(t *testing.T) {
	f := newPlanFixture(t)
	full := f.args(f.signed("profile.json", nil))
	for _, flag := range []string{"--profile", "--inspect", "--identity", "--known-hosts", "--audit-log", "--audit-key"} {
		var without []string
		for i := 0; i < len(full); i += 2 {
			if full[i] != flag {
				without = append(without, full[i], full[i+1])
			}
		}
		f.refused(2, flag, without...)
	}
	for _, extra := range [][]string{
		{"extra"},
		{"--timeout", "0s"},
		{"--inspect", "root@host-a"},
		{"--inspect", "host-a"},
		{"--trusted-key", "key"},
		{"--threshold", "1"},
		{"--yes"},
		{"--target", "ssh=host-a"},
		{"--baseline", "file"},
	} {
		f.refused(2, "Usage:", append(append([]string{}, full...), extra...)...)
	}
	if code, stdout, stderr := f.run("--help"); code != 0 || !strings.Contains(stdout, "--allow-downgrade") || stderr != "" {
		t.Errorf("help: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestPlanFileFailures(t *testing.T) {
	f := newPlanFixture(t)
	f.refused(1, "read profile", f.args(f.path("missing.json"))...)
	profile := f.signed("profile.json", nil)
	f.refused(1, "audit key", f.args(profile, "--audit-key", f.path("missing.key"))...)
	f.refused(3, "profile rejected", f.args(f.file("huge.json", make([]byte, 3<<20)))...)
}

func TestPlanRefusesDowngradeWithoutFlag(t *testing.T) {
	f := newPlanFixture(t)
	f.accept()
	f.refused(3, "--allow-downgrade", f.args(f.signed("weak.json", weaker))...)
	if len(f.prompts) != 0 {
		t.Error("prompted without --allow-downgrade")
	}
	if r := f.current(context.Background()); r.Version != 1 || r.Action != policy.ActionAccept {
		t.Errorf("accepted profile changed: %+v", r)
	}
}

func TestPlanRefusesUnconfirmedDowngrade(t *testing.T) {
	const right = "baseline-2026@2"
	type confirm func(*testing.T, *planFixture) func(string) (string, error)
	answer := func(s string, err error) confirm {
		return func(*testing.T, *planFixture) func(string) (string, error) {
			return func(string) (string, error) { return s, err }
		}
	}
	tests := map[string]confirm{
		// The answers are right, but they do not come from a terminal.
		"file instead of terminal": func(t *testing.T, f *planFixture) func(string) (string, error) {
			in, err := os.Open(f.file("answer", []byte(right+"\n")))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = in.Close() })
			return ttyConfirm(in, in)
		},
		"pipe instead of terminal": func(t *testing.T, _ *planFixture) func(string) (string, error) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
			if _, err := io.WriteString(w, right+"\n"); err != nil {
				t.Fatal(err)
			}
			return ttyConfirm(r, w)
		},
		"yes":           answer("yes", nil),
		"other version": answer("baseline-2026@1", nil),
		"empty":         answer("", nil),
		"read error":    answer(right, errors.New("closed")),
		"no prompt":     func(*testing.T, *planFixture) func(string) (string, error) { return nil },
	}
	for name, build := range tests {
		t.Run(name, func(t *testing.T) {
			f := newPlanFixture(t)
			f.accept()
			f.deps.confirm = build(t, f)
			f.refused(3, "not confirmed", f.args(f.signed("weak.json", weaker), "--allow-downgrade")...)
			if r := f.current(context.Background()); r.Version != 1 || r.Action != policy.ActionAccept {
				t.Errorf("accepted profile changed: %+v", r)
			}
		})
	}
}

func TestPlanDowngradeNeedsAuditKey(t *testing.T) {
	f := newPlanFixture(t)
	f.accept()
	args := f.args(f.signed("weak.json", weaker), "--allow-downgrade")
	f.refused(2, "--audit-key", append(args, "--audit-key", "")...)
	// Another key cannot verify the log: nothing is accepted.
	other := f.path("other.key")
	if err := signing.WriteKeyFile(other, testKey(t)); err != nil {
		t.Fatal(err)
	}
	f.refused(1, "audit log unverified", append(args, "--audit-key", other)...)
	if len(f.prompts) != 0 {
		t.Error("prompted although the audit log did not verify")
	}
}

func TestPlanFailingAudit(t *testing.T) {
	t.Run("tampered log", func(t *testing.T) {
		f := newPlanFixture(t)
		f.accept()
		b, err := os.ReadFile(f.path("audit.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		f.file("audit.jsonl", bytes.Replace(b, []byte(`"actor":"ostoya"`), []byte(`"actor":"mallory"`), 1))
		f.refused(1, "audit log unverified", f.args(f.signed("weak.json", weaker), "--allow-downgrade")...)
	})
	t.Run("head removed", func(t *testing.T) {
		f := newPlanFixture(t)
		f.accept()
		if err := os.Remove(f.path("audit.head")); err != nil {
			t.Fatal(err)
		}
		f.refused(1, "audit log unverified", f.args(f.signed("base.json", nil))...)
	})
	t.Run("acceptance cannot be written", func(t *testing.T) {
		f := newPlanFixture(t)
		f.refused(1, "audit entry not written",
			f.args(f.signed("base.json", nil), "--audit-head", f.path("missing/audit.head"))...)
	})
	t.Run("downgrade cannot be written", func(t *testing.T) {
		f := newPlanFixture(t)
		if err := os.Mkdir(f.path("heads"), 0o700); err != nil {
			t.Fatal(err)
		}
		head := f.path("heads/audit.head")
		f.accept("--audit-head", head)
		f.deps.confirm = func(string) (string, error) {
			return "baseline-2026@2", os.RemoveAll(f.path("heads"))
		}
		f.refused(1, "audit entry not written",
			f.args(f.signed("weak.json", weaker), "--audit-head", head, "--allow-downgrade")...)
	})
}

func TestPlanConfirmedDowngradeIsAuditedBeforeHostsAreContacted(t *testing.T) {
	f := newPlanFixture(t)
	f.accept()
	f.deps.confirm = func(prompt string) (string, error) {
		f.prompts = append(f.prompts, prompt)
		return "baseline-2026@2\n", nil
	}
	inspect := f.deps.inspector
	f.deps.inspector = fakeInspector(func(ctx context.Context, h transport.Host, c credentials) ([]inventory.State, error) {
		if r := f.current(ctx); r.Version != 2 || r.Action != policy.ActionDowngrade {
			t.Errorf("host contacted before the downgrade was recorded: %+v", r)
		}
		return inspect.Inspect(ctx, h, c)
	})
	code, stdout, stderr := f.run(f.args(f.signed("weak.json", weaker), "--allow-downgrade")...)
	if code != 0 || stdout != "--- a\n+++ b\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if len(f.prompts) != 1 || !strings.Contains(f.prompts[0], "baseline-2026@2") || len(f.inspected) != 1 {
		t.Errorf("prompts %q, inspected %d", f.prompts, len(f.inspected))
	}
	res, err := audit.VerifyFile(context.Background(), f.path("audit.jsonl"), f.path("audit.head"),
		[]signing.PublicKey{f.auditKey.Public()})
	if err != nil || res.Entries != 2 {
		t.Fatalf("audit log: %d entries, %v", res.Entries, err)
	}
}

func TestPlanExitStatus(t *testing.T) {
	unreachable := func(context.Context, policy.Verified, []inventory.State) (planResult, error) {
		return planResult{diff: []byte("diff\n"), unreachable: []string{"host-a:22 sshd: no hybrid key exchange"}}, nil
	}
	failing := func(context.Context, policy.Verified, []inventory.State) (planResult, error) {
		return planResult{diff: []byte("partial")}, errors.New("render failed")
	}
	broken := fakeInspector(func(context.Context, transport.Host, credentials) ([]inventory.State, error) {
		return nil, errors.New("connection refused")
	})
	empty := fakeInspector(func(context.Context, transport.Host, credentials) ([]inventory.State, error) {
		return nil, nil
	})
	tests := []struct {
		name, stdout, stderr string
		code                 int
		change               func(*planFixture)
	}{
		{name: "planned", code: 0, stdout: "--- a\n+++ b\n", change: func(*planFixture) {}},
		{name: "cannot reach level", code: 4, stdout: "diff\n", stderr: "no hybrid key exchange",
			change: func(f *planFixture) { f.deps.planner = unreachable }},
		{name: "inspection failure wins over level", code: 1, stdout: "diff\n", stderr: "connection refused",
			change: func(f *planFixture) { f.deps.planner, f.deps.inspector = unreachable, broken }},
		{name: "no service", code: 1, stdout: "--- a\n+++ b\n", stderr: "no service found",
			change: func(f *planFixture) { f.deps.inspector = empty }},
		{name: "planner failure", code: 1, stderr: "render failed",
			change: func(f *planFixture) { f.deps.planner = failing }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newPlanFixture(t)
			tt.change(f)
			code, stdout, stderr := f.run(f.args(f.signed("base.json", nil))...)
			if code != tt.code || stdout != tt.stdout || !strings.Contains(stderr, tt.stderr) {
				t.Errorf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
			}
		})
	}
}
