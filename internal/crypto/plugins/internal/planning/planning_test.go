package planning

import (
	"errors"
	"strings"
	"testing"

	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/managed"
)

func TestParseVersion(t *testing.T) {
	tests := []struct {
		version, prefix string
		want            Version
		ok              bool
	}{
		{"OpenSSH_10.0p2; OpenSSL 3.5.9", "OpenSSH_", Version{10, 0, 0}, true},
		{"OpenSSH_9.2", "OpenSSH_", Version{9, 2, 0}, true},
		{"OpenSSH_10.0p2; OpenSSL 3.5.9", "OpenSSL ", Version{3, 5, 9}, true},
		{"nginx/1.26.3; OpenSSL 3.0.22", "nginx/", Version{1, 26, 3}, true},
		{"Caddy v2.10.2; Go 1.25.0", "Go ", Version{1, 25, 0}, true},
		{"Caddy v2.10.2; Go 1.24rc1", "Go ", Version{1, 24, 0}, true},
		{"Caddy v2.10.2", "Go ", Version{}, false},
		{"nginx/1.26.3; BoringSSL", "OpenSSL ", Version{}, false},
		{"OpenSSH_10", "OpenSSH_", Version{}, false},
		{"xOpenSSH_10.0", "OpenSSH_", Version{}, false},
		{"OpenSSH_9999999.1", "OpenSSH_", Version{}, false},
	}
	for _, tt := range tests {
		got, ok := ParseVersion(tt.version, tt.prefix)
		if got != tt.want || ok != tt.ok {
			t.Errorf("ParseVersion(%q, %q) = %v, %v; want %v, %v", tt.version, tt.prefix, got, ok, tt.want, tt.ok)
		}
	}
	v := Version{3, 5, 0}
	if !v.AtLeast(3, 5, 0) || !v.AtLeast(3, 0, 22) || v.AtLeast(3, 5, 1) || v.AtLeast(4, 0, 0) {
		t.Error("AtLeast")
	}
}

func profile(minimum int) policy.Profile {
	return policy.Profile{Spec: policy.Settings{MinimumLevel: minimum}}
}

func TestProjectNeverLowers(t *testing.T) {
	s := inventory.State{Service: "svc", Algorithms: []string{"tls-group:X25519MLKEM768", "tls-group:SecP384r1MLKEM1024"}}
	pl, err := New("svc", s, profile(2))
	if err != nil {
		t.Fatal(err)
	}
	if pl.CurrentLevel() != 3 {
		t.Fatalf("current level %d", pl.CurrentLevel())
	}
	_, err = pl.Project([]string{"tls-group"}, nil, []Candidate{{Algorithm: "tls-group:X25519MLKEM768", Token: "x"}})
	var le *plugins.LevelError
	if !errors.As(err, &le) || !strings.Contains(le.Reason, "lower the level from 3 to 2") {
		t.Fatalf("Project = %v", err)
	}
}

func TestCandidatesKeepFloor(t *testing.T) {
	s := inventory.State{Service: "svc", Algorithms: []string{"ssh-kex:mlkem768x25519-sha256"}}
	pl, err := New("svc", s, profile(2))
	if err != nil {
		t.Fatal(err)
	}
	got, err := pl.Candidates([]Candidate{
		{Algorithm: "ssh-kex:mlkem768x25519-sha256", Token: "a"},
		{Algorithm: "ssh-kex:curve25519-sha256", Token: "b"},
		{Algorithm: "ssh-kex:mlkem768x25519-sha256", Token: "a"},
	})
	if err != nil || len(got) != 1 || got[0].Token != "a" || got[0].Level != 2 {
		t.Fatalf("Candidates = %+v, %v", got, err)
	}
	if _, err := pl.Candidates([]Candidate{{Algorithm: "ssh-kex:diffie-hellman-group1-sha1"}}); !errors.Is(err, plugins.ErrCannotReachLevel) {
		t.Errorf("forbidden candidate: %v", err)
	}
	if _, err := pl.Candidates([]Candidate{{Algorithm: "ssh-kex:made-up"}}); !errors.Is(err, plugins.ErrCannotReachLevel) {
		t.Errorf("unknown candidate: %v", err)
	}
}

func TestProjectRejectsRetainedForbiddenSetting(t *testing.T) {
	s := inventory.State{Service: "svc", Algorithms: []string{"tls-proto:TLSv1", "tls-group:X25519"}}
	pl, err := New("svc", s, profile(2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pl.Project([]string{"tls-group"}, nil, []Candidate{{Algorithm: "tls-group:X25519MLKEM768"}}); !errors.Is(err, plugins.ErrCannotReachLevel) {
		t.Errorf("retained TLSv1 accepted: %v", err)
	}
	lvl, err := pl.Project([]string{"tls-group", "tls-proto"}, nil, []Candidate{{Algorithm: "tls-proto:TLSv1.3"}, {Algorithm: "tls-group:X25519MLKEM768"}})
	if err != nil || lvl != 2 {
		t.Errorf("replaced TLSv1: %d, %v", lvl, err)
	}
}

func TestFileChangeRequiresInspectedFile(t *testing.T) {
	f := managed.File{Path: "/etc/x/50-ostoya.conf", Template: "# c\nA %s\n", Lists: []managed.List{{Separator: ",", Vocabulary: []string{"a"}}}}
	s := inventory.State{Service: "svc", HostID: "h"}
	pl, err := New("svc", s, profile(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pl.FileChange(f, [][]string{{"a"}}, 1, nil); !errors.Is(err, plugins.ErrManagedFile) {
		t.Errorf("uninspected file: %v", err)
	}
	pl.State.ManagedFile = inventory.ManagedFile{Path: f.Path, Status: inventory.ManagedAbsent}
	c, err := pl.FileChange(f, [][]string{{"a"}}, 1, []plan.PendingAction{{Kind: plan.ActionCertificate}})
	if err != nil || len(c) != 1 || string(c[0].After) != "# c\nA a\n" || c[0].Exists || c[0].ID != "h/svc" {
		t.Fatalf("FileChange = %+v, %v", c, err)
	}
	if _, err := pl.FileChange(f, [][]string{{"b"}}, 1, nil); err == nil {
		t.Error("name outside the vocabulary rendered")
	}
}

func TestCertificateAction(t *testing.T) {
	s := inventory.State{Service: "svc", Algorithms: []string{"cert-key:rsa:2048"}}
	p := profile(2)
	pl, _ := New("svc", s, p)
	if _, ok := pl.CertificateAction(); ok {
		t.Error("action without certificate requirements")
	}
	p.Spec.Certificates = policy.Certificates{KeyType: "ecdsa", MaxLifetimeDays: 30}
	pl, _ = New("svc", s, p)
	a, ok := pl.CertificateAction()
	if !ok || a.Kind != plan.ActionCertificate || !strings.Contains(a.Detail, "key type ecdsa and lifetime at most 30 days") || !strings.Contains(a.Detail, "rsa:2048") {
		t.Errorf("action = %+v", a)
	}
}
