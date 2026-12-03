package policy_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/core/signing"
)

// No maintainer key exists yet, so the shipped keys file is empty and the
// production verifier must reject every profile.
func TestDefaultVerifierHasNoKeysYet(t *testing.T) {
	v, err := policy.DefaultVerifier()
	if !errors.Is(err, policy.ErrNoTrustedKeys) {
		t.Fatalf("err = %v, want ErrNoTrustedKeys", err)
	}
	if v != nil {
		t.Error("verifier returned with no keys")
	}
	m := newMaintainer(t)
	if _, err := policy.Load(signedProfile(t, baseProfile(), m.key), v); !errors.Is(err, policy.ErrNoTrustedKeys) {
		t.Fatalf("Load with default verifier: err = %v, want ErrNoTrustedKeys", err)
	}
}

func keyLine(t *testing.T, k *signing.PrivateKey) string {
	t.Helper()
	b, err := k.Public().MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestKeysFile(t *testing.T) {
	a, b := newKey(t), newKey(t)
	file := "# maintainers\n\n" + keyLine(t, a) + "\n  " + keyLine(t, b) + "  \n"
	v, err := policy.VerifierFromKeysFile([]byte(file))
	if err != nil {
		t.Fatal(err)
	}
	if v.Purpose() != signing.PurposeProfileStable {
		t.Errorf("purpose = %s", v.Purpose())
	}
	if m, n := v.Threshold(); m != policy.Threshold || n != 2 {
		t.Errorf("threshold = %d of %d, want %d of 2", m, n, policy.Threshold)
	}
	if _, err := policy.Load(signedProfile(t, baseProfile(), b), v); err != nil {
		t.Fatal(err)
	}
}

func TestKeysFileRejectsBadInput(t *testing.T) {
	a := newKey(t)
	line := keyLine(t, a)
	cases := map[string]struct {
		file     string
		sentinel error
	}{
		"empty":         {"", policy.ErrNoTrustedKeys},
		"comments only": {"# none\n\n", policy.ErrNoTrustedKeys},
		"duplicate key": {line + "\n" + line + "\n", policy.ErrInvalid},
		"garbage":       {"ssh-ed25519 AAAA\n", policy.ErrInvalid},
		"bad base64":    {"ostoya-hybrid-v1:!!!\n", policy.ErrInvalid},
		"short key":     {line[:len(line)-8] + "\n", policy.ErrInvalid},
		"trailing text": {line + " comment\n", policy.ErrInvalid},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			v, err := policy.VerifierFromKeysFile([]byte(c.file))
			if !errors.Is(err, c.sentinel) {
				t.Fatalf("err = %v, want %v", err, c.sentinel)
			}
			if v != nil {
				t.Error("verifier returned")
			}
			if strings.Contains(err.Error(), line[20:60]) {
				t.Error("error echoes key material")
			}
		})
	}
}

func TestThresholdIsAtLeastOne(t *testing.T) {
	if policy.Threshold < 1 {
		t.Fatalf("Threshold = %d", policy.Threshold)
	}
}
