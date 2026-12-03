package policy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kvmyk/ostoya/internal/core/audit"
	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/core/signing"
)

// Invariants 1 and 12: a new profile never lowers the level automatically.
// The last accepted profile is read from the verified audit log; the
// embedded baseline is a floor. A downgrade needs AllowDowngrade, a
// confirmation and a written audit entry.

type env struct {
	t   *testing.T
	m   maintainer
	log policy.AuditLog
}

func newEnv(t *testing.T) *env {
	t.Helper()
	policy.SetBaseline(t, nil)
	dir := t.TempDir()
	return &env{
		t:   t,
		m:   newMaintainer(t),
		log: policy.AuditLog{Path: filepath.Join(dir, "audit.jsonl"), Key: newKey(t)},
	}
}

func (e *env) accept(p policy.Profile, opts policy.AcceptOptions) (policy.Decision, error) {
	e.t.Helper()
	return policy.Accept(context.Background(), e.m.load(e.t, p), e.log, opts)
}

func (e *env) mustAccept(p policy.Profile, want policy.Outcome) policy.Decision {
	e.t.Helper()
	d, err := e.accept(p, policy.AcceptOptions{})
	if err != nil {
		e.t.Fatalf("accept %s v%d: %v", p.Metadata.Name, p.Metadata.Version, err)
	}
	if d.Outcome != want {
		e.t.Fatalf("outcome = %v, want %v", d.Outcome, want)
	}
	return d
}

func (e *env) entries() []audit.Entry {
	e.t.Helper()
	b, err := os.ReadFile(e.log.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		e.t.Fatal(err)
	}
	if len(b) == 0 {
		return nil
	}
	if _, err := audit.VerifyFile(context.Background(), e.log.Path, audit.HeadPathFor(e.log.Path), []signing.PublicKey{e.log.Key.Public()}); err != nil {
		e.t.Fatalf("audit log does not verify: %v", err)
	}
	var out []audit.Entry
	for _, line := range bytes.Split(bytes.TrimSuffix(b, []byte("\n")), []byte("\n")) {
		var en audit.Entry
		if err := json.Unmarshal(line, &en); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, en)
	}
	return out
}

func v(n uint64) func(p *policy.Profile) {
	return func(p *policy.Profile) { p.Metadata.Version = n }
}

func both(fs ...func(p *policy.Profile)) func(p *policy.Profile) {
	return func(p *policy.Profile) {
		for _, f := range fs {
			f(p)
		}
	}
}

func TestAcceptRecordsFirstProfile(t *testing.T) {
	e := newEnv(t)
	d := e.mustAccept(baseProfile(), policy.Accepted)
	if d.Previous != nil {
		t.Errorf("previous = %+v, want none", d.Previous)
	}
	es := e.entries()
	if len(es) != 1 || es[0].Action != "policy.accept" {
		t.Fatalf("entries = %+v", es)
	}
	data := es[0].Data
	if data["name"] != "baseline-2026" || data["version"] != "3" || data["minimumLevel"] != "2" || data["digest"] != digest(canonical(t, baseProfile())) {
		t.Errorf("entry data = %v", data)
	}
	if es[0].Target != "baseline-2026" {
		t.Errorf("target = %q", es[0].Target)
	}
	cur, err := policy.Current(context.Background(), e.log.Path, "", []signing.PublicKey{e.log.Key.Public()})
	if err != nil {
		t.Fatal(err)
	}
	if cur == nil || cur.Version != 3 || cur.Name != "baseline-2026" || cur.Action != "policy.accept" || cur.MinimumLevel != 2 {
		t.Errorf("current = %+v", cur)
	}
}

func TestAcceptSameProfileIsUnchanged(t *testing.T) {
	e := newEnv(t)
	e.mustAccept(baseProfile(), policy.Accepted)
	d := e.mustAccept(baseProfile(), policy.Unchanged)
	if d.Previous == nil || d.Previous.Version != 3 {
		t.Errorf("previous = %+v", d.Previous)
	}
	if n := len(e.entries()); n != 1 {
		t.Errorf("entries = %d, want 1", n)
	}
}

func TestAcceptStricterProfile(t *testing.T) {
	e := newEnv(t)
	e.mustAccept(baseProfile(), policy.Accepted)
	e.mustAccept(with(both(v(4), func(p *policy.Profile) {
		p.Spec.SSH.Kex = []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com"}
		p.Spec.Certificates.MaxLifetimeDays = 60
	})), policy.Accepted)
	// A different name is fine when it is not weaker and has a higher version.
	e.mustAccept(with(both(v(5), func(p *policy.Profile) {
		p.Metadata.Name = "strict-2027"
		p.Spec.SSH.Kex = []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com"}
		p.Spec.Certificates.MaxLifetimeDays = 60
	})), policy.Accepted)
	if n := len(e.entries()); n != 3 {
		t.Errorf("entries = %d, want 3", n)
	}
}

// Every change below weakens the accepted v3 profile and must be refused
// without AllowDowngrade, leaving the audit log untouched.
func TestAcceptRefusesDowngrades(t *testing.T) {
	cases := map[string]func(p *policy.Profile){
		"older version (replay)":         v(2),
		"same version, other content":    func(p *policy.Profile) { p.Spec.Certificates.MaxLifetimeDays = 30 },
		"minimumLevel drop":              both(v(4), func(p *policy.Profile) { p.Spec.MinimumLevel = 1 }),
		"tls protocol added":             both(v(4), func(p *policy.Profile) { p.Spec.TLS.Protocols = []string{"TLSv1.3", "TLSv1.2"} }),
		"psk no longer required":         both(v(4), func(p *policy.Profile) { p.Spec.MinimumLevel = 1; p.Spec.WireGuard.RequirePSK = false }),
		"psk rotated less often":         both(v(4), func(p *policy.Profile) { p.Spec.WireGuard.PSKRotationDays = 31 }),
		"longer certificate lifetime":    both(v(4), func(p *policy.Profile) { p.Spec.Certificates.MaxLifetimeDays = 365 }),
		"smaller certificate key":        both(v(4), func(p *policy.Profile) { p.Spec.Certificates.KeyBits = 256 }),
		"name switch with lower version": func(p *policy.Profile) { p.Metadata.Name = "legacy"; p.Metadata.Version = 1 },
		"name switch with lower level": both(v(10), func(p *policy.Profile) {
			p.Metadata.Name = "legacy"
			p.Spec.MinimumLevel = 1
			p.Spec.SSH.Kex = []string{"curve25519-sha256"}
		}),
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.mustAccept(baseProfile(), policy.Accepted)
			d, err := e.accept(with(f), policy.AcceptOptions{})
			if !errors.Is(err, policy.ErrDowngrade) {
				t.Fatalf("err = %v, want ErrDowngrade", err)
			}
			if len(d.Violations) == 0 {
				t.Error("no violations reported")
			}
			if n := len(e.entries()); n != 1 {
				t.Errorf("entries = %d, want 1 (nothing written)", n)
			}
		})
	}
}

// Weakest and best levels per category, from a stricter starting point.
func TestAcceptRefusesWeakerAlgorithms(t *testing.T) {
	strict := with(func(p *policy.Profile) {
		p.Spec.MinimumLevel = 2
		p.Spec.SSH.Kex = []string{"mlkem1024nistp384-sha384", "mlkem768x25519-sha256"}
		p.Spec.TLS.Groups = []string{"SecP384r1MLKEM1024", "X25519MLKEM768"}
	})
	cases := map[string]func(p *policy.Profile){
		"weaker ssh kex added":   both(v(4), func(p *policy.Profile) { p.Spec.SSH.Kex = append(p.Spec.SSH.Kex, "curve25519-sha256") }),
		"weaker tls group added": both(v(4), func(p *policy.Profile) { p.Spec.TLS.Groups = append(p.Spec.TLS.Groups, "X25519") }),
		"best ssh kex removed":   both(v(4), func(p *policy.Profile) { p.Spec.SSH.Kex = []string{"mlkem768x25519-sha256"} }),
		"best tls group removed": both(v(4), func(p *policy.Profile) { p.Spec.TLS.Groups = []string{"X25519MLKEM768"} }),
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.mustAccept(strict, policy.Accepted)
			cand := strict
			cand.Spec.SSH.Kex = append([]string(nil), strict.Spec.SSH.Kex...)
			cand.Spec.TLS.Groups = append([]string(nil), strict.Spec.TLS.Groups...)
			f(&cand)
			if _, err := e.accept(cand, policy.AcceptOptions{}); !errors.Is(err, policy.ErrDowngrade) {
				t.Fatalf("err = %v, want ErrDowngrade", err)
			}
		})
	}
}

func TestBaselineIsFloor(t *testing.T) {
	e := newEnv(t)
	policy.SetBaseline(t, signedProfile(t, baseProfile(), e.m.key))

	weaker := with(both(v(7), func(p *policy.Profile) {
		p.Spec.MinimumLevel = 1
		p.Spec.SSH.Kex = []string{"curve25519-sha256"}
	}))
	if _, err := e.accept(weaker, policy.AcceptOptions{}); !errors.Is(err, policy.ErrDowngrade) {
		t.Fatalf("weaker than baseline without state: err = %v, want ErrDowngrade", err)
	}
	if _, err := e.accept(with(v(2)), policy.AcceptOptions{}); !errors.Is(err, policy.ErrDowngrade) {
		t.Fatalf("older than baseline: err = %v, want ErrDowngrade", err)
	}
	e.mustAccept(baseProfile(), policy.Accepted)

	// Wiping the local state (log and head) does not lower the floor.
	if err := os.Remove(e.log.Path); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(audit.HeadPathFor(e.log.Path)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.accept(weaker, policy.AcceptOptions{}); !errors.Is(err, policy.ErrDowngrade) {
		t.Fatalf("after wiping state: err = %v, want ErrDowngrade", err)
	}
}

func TestBaselineMustVerify(t *testing.T) {
	e := newEnv(t)
	policy.SetBaseline(t, signedProfile(t, baseProfile(), newKey(t)))
	if _, err := e.accept(with(v(4)), policy.AcceptOptions{}); !errors.Is(err, policy.ErrSignature) {
		t.Fatalf("baseline signed by an untrusted key: err = %v, want ErrSignature", err)
	}
	policy.SetBaseline(t, rawEnvelope(t, canonical(t, baseProfile())))
	if _, err := e.accept(with(v(4)), policy.AcceptOptions{}); !errors.Is(err, policy.ErrSignature) {
		t.Fatalf("unsigned baseline: err = %v, want ErrSignature", err)
	}
	if n := len(e.entries()); n != 0 {
		t.Errorf("entries = %d, want 0", n)
	}
}

func TestAcceptFailsClosedOnUnverifiedAudit(t *testing.T) {
	tamper := map[string]func(t *testing.T, e *env){
		"modified entry": func(t *testing.T, e *env) {
			b, err := os.ReadFile(e.log.Path)
			if err != nil {
				t.Fatal(err)
			}
			i := bytes.Index(b, []byte(`"version":"3"`))
			if i < 0 {
				t.Fatal("entry not found")
			}
			f, err := os.OpenFile(filepath.Clean(e.log.Path), os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			if _, err := f.WriteAt([]byte("9"), int64(i+len(`"version":"`))); err != nil {
				t.Fatal(err)
			}
		},
		"head removed": func(t *testing.T, e *env) {
			if err := os.Remove(audit.HeadPathFor(e.log.Path)); err != nil {
				t.Fatal(err)
			}
		},
		"log removed, head kept": func(t *testing.T, e *env) {
			if err := os.Remove(e.log.Path); err != nil {
				t.Fatal(err)
			}
		},
		"log truncated": func(t *testing.T, e *env) {
			if err := os.WriteFile(filepath.Clean(e.log.Path), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"other audit key": func(t *testing.T, e *env) {
			e.log.Key = newKey(t)
		},
	}
	for name, f := range tamper {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.mustAccept(baseProfile(), policy.Accepted)
			f(t, e)
			if _, err := e.accept(with(v(4)), policy.AcceptOptions{}); !errors.Is(err, policy.ErrAuditUnverified) {
				t.Fatalf("err = %v, want ErrAuditUnverified", err)
			}
			if _, err := policy.Current(context.Background(), e.log.Path, "", []signing.PublicKey{e.log.Key.Public()}); !errors.Is(err, policy.ErrAuditUnverified) {
				t.Fatalf("Current: err = %v, want ErrAuditUnverified", err)
			}
		})
	}
}

// A policy entry that does not decode (e.g. written by a buggy version) is
// an unverified state, not "no state".
func TestAcceptRejectsCorruptPolicyEntry(t *testing.T) {
	e := newEnv(t)
	w, err := audit.Open(context.Background(), e.log.Path, e.log.Key, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(context.Background(), audit.Event{Actor: "ostoya", Action: "policy.accept", Data: map[string]string{"name": "x"}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.accept(baseProfile(), policy.AcceptOptions{}); !errors.Is(err, policy.ErrAuditUnverified) {
		t.Fatalf("err = %v, want ErrAuditUnverified", err)
	}
}

func TestAcceptIgnoresOtherAuditEntries(t *testing.T) {
	e := newEnv(t)
	e.mustAccept(baseProfile(), policy.Accepted)
	w, err := audit.Open(context.Background(), e.log.Path, e.log.Key, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(context.Background(), audit.Event{Actor: "ostoya", Action: "apply.backup", Data: map[string]string{"version": "1"}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.accept(with(v(2)), policy.AcceptOptions{}); !errors.Is(err, policy.ErrDowngrade) {
		t.Fatalf("err = %v, want ErrDowngrade", err)
	}
}

func weakerV4() policy.Profile {
	return with(both(v(4), func(p *policy.Profile) {
		p.Spec.MinimumLevel = 1
		p.Spec.SSH.Kex = []string{"curve25519-sha256"}
	}))
}

func TestDowngradeNeedsConfirmation(t *testing.T) {
	answer := func(s string, err error) func(string) (string, error) {
		return func(string) (string, error) { return s, err }
	}
	cases := map[string]policy.AcceptOptions{
		"no confirm callback":  {AllowDowngrade: true},
		"wrong answer":         {AllowDowngrade: true, Confirm: answer("yes", nil)},
		"wrong version":        {AllowDowngrade: true, Confirm: answer("baseline-2026@3", nil)},
		"confirm error":        {AllowDowngrade: true, Confirm: answer("baseline-2026@4", errors.New("no tty"))},
		"empty answer":         {AllowDowngrade: true, Confirm: answer("", nil)},
		"confirm without flag": {Confirm: answer("baseline-2026@4", nil)},
	}
	for name, opts := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.mustAccept(baseProfile(), policy.Accepted)
			_, err := e.accept(weakerV4(), opts)
			if !errors.Is(err, policy.ErrDowngrade) {
				t.Fatalf("err = %v, want ErrDowngrade", err)
			}
			if opts.AllowDowngrade && !errors.Is(err, policy.ErrNotConfirmed) {
				t.Errorf("err = %v, want ErrNotConfirmed", err)
			}
			if n := len(e.entries()); n != 1 {
				t.Errorf("entries = %d, want 1", n)
			}
		})
	}
}

func TestConfirmedDowngradeIsAudited(t *testing.T) {
	e := newEnv(t)
	e.mustAccept(baseProfile(), policy.Accepted)
	var prompt string
	d, err := e.accept(weakerV4(), policy.AcceptOptions{
		AllowDowngrade: true,
		Actor:          "operator",
		Confirm: func(p string) (string, error) {
			prompt = p
			return " baseline-2026@4\n", nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.Outcome != policy.Downgraded || len(d.Violations) == 0 {
		t.Fatalf("decision = %+v", d)
	}
	if !strings.Contains(prompt, "baseline-2026@4") || !strings.Contains(prompt, d.Violations[0]) {
		t.Errorf("prompt = %q", prompt)
	}
	es := e.entries()
	if len(es) != 2 {
		t.Fatalf("entries = %d, want 2", len(es))
	}
	last := es[1]
	if last.Action != "policy.downgrade" || last.Actor != "operator" || last.Data["version"] != "4" ||
		last.Data["previousVersion"] != "3" || last.Data["previousDigest"] != digest(canonical(t, baseProfile())) || last.Data["violations"] == "" {
		t.Errorf("downgrade entry = %+v", last)
	}

	// The confirmed profile is now the accepted one: re-running it is
	// unchanged and does not prompt again, and v3 is now an old version, so
	// it is refused like any replay.
	e.mustAccept(weakerV4(), policy.Unchanged)
	if _, err := e.accept(baseProfile(), policy.AcceptOptions{}); !errors.Is(err, policy.ErrDowngrade) {
		t.Fatalf("replay of v3: err = %v, want ErrDowngrade", err)
	}
	e.mustAccept(with(v(5)), policy.Accepted)
}

func TestDowngradeBelowBaselineStaysConfirmed(t *testing.T) {
	e := newEnv(t)
	policy.SetBaseline(t, signedProfile(t, baseProfile(), e.m.key))
	confirm := policy.AcceptOptions{AllowDowngrade: true, Confirm: func(string) (string, error) { return "baseline-2026@4", nil }}
	if d, err := e.accept(weakerV4(), confirm); err != nil || d.Outcome != policy.Downgraded {
		t.Fatalf("decision = %+v, err = %v", d, err)
	}
	e.mustAccept(weakerV4(), policy.Unchanged)
}

// The audit entry is written before acceptance: if it fails, the downgrade
// is refused.
func TestDowngradeRefusedWhenAuditWriteFails(t *testing.T) {
	e := newEnv(t)
	e.mustAccept(baseProfile(), policy.Accepted)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d, err := policy.Accept(ctx, e.m.load(t, weakerV4()), e.log, policy.AcceptOptions{
		AllowDowngrade: true,
		Confirm: func(string) (string, error) {
			cancel()
			return "baseline-2026@4", nil
		},
	})
	if !errors.Is(err, policy.ErrAuditWrite) {
		t.Fatalf("err = %v, want ErrAuditWrite", err)
	}
	if d.Outcome == policy.Downgraded {
		t.Error("outcome reports a downgrade")
	}
	if n := len(e.entries()); n != 1 {
		t.Errorf("entries = %d, want 1", n)
	}
}

func TestAcceptRejectsZeroVerified(t *testing.T) {
	e := newEnv(t)
	_, err := policy.Accept(context.Background(), policy.Verified{}, e.log, policy.AcceptOptions{AllowDowngrade: true, Confirm: func(string) (string, error) { return "", nil }})
	if !errors.Is(err, policy.ErrSignature) {
		t.Fatalf("err = %v, want ErrSignature", err)
	}
	if n := len(e.entries()); n != 0 {
		t.Errorf("entries = %d", n)
	}
}

func TestAcceptNeedsAuditKey(t *testing.T) {
	e := newEnv(t)
	e.log.Key = nil
	if _, err := e.accept(baseProfile(), policy.AcceptOptions{}); !errors.Is(err, policy.ErrAuditUnverified) {
		t.Fatalf("err = %v, want ErrAuditUnverified", err)
	}
}
