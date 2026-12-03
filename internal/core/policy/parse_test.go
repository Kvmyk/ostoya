package policy_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kvmyk/ostoya/internal/core/policy"
)

// Invariant 12 (content): a profile may not list level-0 or unknown
// algorithms, and the best key exchange of each section must reach
// minimumLevel. These checks run after the signature check, so even a
// correctly signed profile is rejected.

func TestLoadRejectsInconsistentProfiles(t *testing.T) {
	cases := map[string]func(p *policy.Profile){
		"level-0 ssh kex":         func(p *policy.Profile) { p.Spec.SSH.Kex = append(p.Spec.SSH.Kex, "diffie-hellman-group14-sha256") },
		"level-0 ssh kex only":    func(p *policy.Profile) { p.Spec.SSH.Kex = []string{"diffie-hellman-group1-sha1"} },
		"level-0 tls protocol":    func(p *policy.Profile) { p.Spec.TLS.Protocols = []string{"TLSv1.3", "TLSv1.1"} },
		"level-0 host key":        func(p *policy.Profile) { p.Spec.SSH.HostKeys = []string{"ssh-ed25519", "ssh-rsa"} },
		"unknown kex":             func(p *policy.Profile) { p.Spec.SSH.Kex = append(p.Spec.SSH.Kex, "made-up-kex") },
		"unknown tls group":       func(p *policy.Profile) { p.Spec.TLS.Groups = append(p.Spec.TLS.Groups, "ffdhe2048") },
		"old host key name":       func(p *policy.Profile) { p.Spec.SSH.HostKeys = []string{"ed25519"} },
		"protocol marker as kex":  func(p *policy.Profile) { p.Spec.SSH.Kex = append(p.Spec.SSH.Kex, "kex-strict-s-v00@openssh.com") },
		"bits smuggled in a name": func(p *policy.Profile) { p.Spec.SSH.HostKeys = []string{"rsa-sha2-256:1024"} },
		"tls group in ssh kex":    func(p *policy.Profile) { p.Spec.SSH.Kex = append(p.Spec.SSH.Kex, "X25519MLKEM768") },
		"ssh kex below minimum":   func(p *policy.Profile) { p.Spec.SSH.Kex = []string{"curve25519-sha256"} },
		"tls groups below minimum": func(p *policy.Profile) {
			p.Spec.TLS.Groups = []string{"X25519", "CurveP256"}
		},
		"level 3 unreachable": func(p *policy.Profile) { p.Spec.MinimumLevel = 3 },
		"minimumLevel 0":      func(p *policy.Profile) { p.Spec.MinimumLevel = 0 },
		"minimumLevel 4":      func(p *policy.Profile) { p.Spec.MinimumLevel = 4 },
		"ecdsa without bits":  func(p *policy.Profile) { p.Spec.Certificates.KeyBits = 0 },
		"rsa below 2048": func(p *policy.Profile) {
			p.Spec.Certificates = policy.Certificates{KeyType: "rsa", KeyBits: 1024, MaxLifetimeDays: 90}
		},
		"old cert key name": func(p *policy.Profile) { p.Spec.Certificates.KeyType = "ecdsa-p384" },
		"ed25519 with bits": func(p *policy.Profile) {
			p.Spec.Certificates = policy.Certificates{KeyType: "ed25519", KeyBits: 256, MaxLifetimeDays: 90}
		},
		"duplicate kex":             func(p *policy.Profile) { p.Spec.SSH.Kex = append(p.Spec.SSH.Kex, p.Spec.SSH.Kex[0]) },
		"empty kex":                 func(p *policy.Profile) { p.Spec.SSH.Kex = []string{} },
		"empty host keys":           func(p *policy.Profile) { p.Spec.SSH.HostKeys = nil },
		"empty protocols":           func(p *policy.Profile) { p.Spec.TLS.Protocols = []string{} },
		"wrong kind":                func(p *policy.Profile) { p.Kind = "CryptoLevels" },
		"wrong apiVersion":          func(p *policy.Profile) { p.APIVersion = "ostoya.dev/v2" },
		"empty name":                func(p *policy.Profile) { p.Metadata.Name = "" },
		"name with spaces":          func(p *policy.Profile) { p.Metadata.Name = "base line" },
		"name with at sign":         func(p *policy.Profile) { p.Metadata.Name = "baseline@3" },
		"version 0":                 func(p *policy.Profile) { p.Metadata.Version = 0 },
		"bad issued date":           func(p *policy.Profile) { p.Metadata.Issued = "2026-13-40" },
		"no sources":                func(p *policy.Profile) { p.Metadata.Sources = nil },
		"http source":               func(p *policy.Profile) { p.Metadata.Sources = []string{"http://www.openssh.org/pq.html"} },
		"relative source":           func(p *policy.Profile) { p.Metadata.Sources = []string{"/pq.html"} },
		"duplicate source":          func(p *policy.Profile) { p.Metadata.Sources = []string{"https://a.example/x", "https://a.example/x"} },
		"psk rotation 0":            func(p *policy.Profile) { p.Spec.WireGuard.PSKRotationDays = 0 },
		"cert lifetime 0":           func(p *policy.Profile) { p.Spec.Certificates.MaxLifetimeDays = 0 },
		"negative cert bits":        func(p *policy.Profile) { p.Spec.Certificates.KeyBits = -384 },
		"ssh kex without hybrid":    func(p *policy.Profile) { p.Spec.SSH.Kex = []string{"curve25519-sha256", "ecdh-sha2-nistp256"} },
		"wireguard psk below level": func(p *policy.Profile) { p.Spec.WireGuard.RequirePSK = false },
	}
	m := newMaintainer(t)
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := policy.Load(signedProfile(t, with(f), m.key), m.v)
			if !errors.Is(err, policy.ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestLoadAcceptsLevel1FallbacksAndLowerMinimum(t *testing.T) {
	m := newMaintainer(t)
	m.load(t, baseProfile())
	m.load(t, with(func(p *policy.Profile) {
		p.Spec.MinimumLevel = 1
		p.Spec.SSH.Kex = []string{"curve25519-sha256"}
		p.Spec.TLS.Groups = []string{"X25519", "CurveP256"}
		p.Spec.TLS.Protocols = []string{"TLSv1.3", "TLSv1.2"}
		p.Spec.WireGuard.RequirePSK = false
	}))
	m.load(t, with(func(p *policy.Profile) {
		p.Spec.MinimumLevel = 3
		p.Spec.SSH.Kex = []string{"mlkem1024nistp384-sha384", "mlkem768x25519-sha256"}
		p.Spec.TLS.Groups = []string{"SecP384r1MLKEM1024", "X25519MLKEM768"}
		p.Spec.Certificates = policy.Certificates{KeyType: "ed25519", MaxLifetimeDays: 30}
	}))
}

// The signed payload must be the canonical encoding, so that every parser
// reads the same signed bytes the same way.
func TestLoadRejectsNonCanonicalPayload(t *testing.T) {
	m := newMaintainer(t)
	good := canonical(t, baseProfile())
	indented, err := json.MarshalIndent(baseProfile(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"indented":      indented,
		"unknown field": bytes.Replace(good, []byte(`"minimumLevel":2`), []byte(`"minimumLevel":2,"threshold":1`), 1),
		"duplicate key": bytes.Replace(good, []byte(`"minimumLevel":2`), []byte(`"minimumLevel":3,"minimumLevel":2`), 1),
		"case variant":  bytes.Replace(good, []byte(`"minimumLevel"`), []byte(`"MinimumLevel"`), 1),
		"trailing data": append(bytes.Clone(good), []byte(`{}`)...),
		"float version": bytes.Replace(good, []byte(`"version":3`), []byte(`"version":3.0`), 1),
		"zero key bits": bytes.Replace(good, []byte(`"keyBits":384`), []byte(`"keyBits":0`), 1),
		"null sources":  bytes.Replace(good, []byte(`"sources":["https://www.openssh.org/pq.html"]`), []byte(`"sources":null`), 1),
		"signers field": bytes.Replace(good, []byte(`"sources"`), []byte(`"signers":[],"sources"`), 1),
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			if bytes.Equal(payload, good) {
				t.Fatal("case did not change the payload")
			}
			if _, err := policy.Load(signedRaw(t, payload, m.key), m.v); !errors.Is(err, policy.ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestCanonicalize(t *testing.T) {
	indented, err := json.MarshalIndent(baseProfile(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got, err := policy.Canonicalize(indented)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, canonical(t, baseProfile())) {
		t.Errorf("canonical form = %s", got)
	}
	dup := bytes.Replace(indented, []byte(`"minimumLevel": 2`), []byte(`"minimumLevel": 3, "minimumLevel": 2`), 1)
	if _, err := policy.Canonicalize(dup); !errors.Is(err, policy.ErrInvalid) {
		t.Errorf("duplicate key: err = %v, want ErrInvalid", err)
	}
	upper := bytes.Replace(indented, []byte(`"minimumLevel"`), []byte(`"MINIMUMLEVEL"`), 1)
	if _, err := policy.Canonicalize(upper); !errors.Is(err, policy.ErrInvalid) {
		t.Errorf("case variant: err = %v, want ErrInvalid", err)
	}
}

// The schema fixture and the shipped source profile must pass the same
// checks as a signed profile, so maintainers can sign them.
func TestShippedProfilesAreValid(t *testing.T) {
	for _, path := range []string{"../../../schemas/testdata/crypto-profile.json", "../../../policies/baseline-2026.json"} {
		t.Run(path, func(t *testing.T) {
			b, err := os.ReadFile(filepath.Clean(path))
			if err != nil {
				t.Fatal(err)
			}
			c, err := policy.Canonicalize(b)
			if err != nil {
				t.Fatal(err)
			}
			var p policy.Profile
			if err := json.Unmarshal(c, &p); err != nil {
				t.Fatal(err)
			}
			if p.Spec.MinimumLevel < 2 {
				t.Errorf("shipped profile has minimumLevel %d, want at least the target level 2", p.Spec.MinimumLevel)
			}
		})
	}
}
