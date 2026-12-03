package level_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/level"
)

func defaultTable(t testing.TB) level.Table {
	t.Helper()
	table, err := level.Default()
	if err != nil {
		t.Fatal(err)
	}
	return table
}

func TestClassify(t *testing.T) {
	table := defaultTable(t)
	tests := []struct {
		name       string
		algorithms []string
		level      int
		weakest    int
		assessed   bool
	}{
		{name: "ssh level 3", algorithms: []string{"ssh-kex:mlkem1024nistp384-sha384"}, level: 3, weakest: 3, assessed: true},
		{name: "ssh hybrid with classical fallback", algorithms: []string{"ssh-kex:mlkem768x25519-sha256", "ssh-kex:curve25519-sha256", "ssh-kex:ecdh-sha2-nistp256", "ssh-hostkey:ssh-ed25519"}, level: 2, weakest: 1, assessed: true},
		{name: "ssh classical", algorithms: []string{"ssh-kex:curve25519-sha256", "ssh-hostkey:rsa-sha2-512"}, level: 1, weakest: 1, assessed: true},
		{name: "forbidden kex wins", algorithms: []string{"ssh-kex:mlkem768x25519-sha256", "ssh-kex:diffie-hellman-group14-sha256"}, level: 0, weakest: 0, assessed: true},
		{name: "unknown kex wins", algorithms: []string{"ssh-kex:mlkem768x25519-sha256", "ssh-kex:made-up-kex"}, level: 0, weakest: 0, assessed: true},
		{name: "forbidden host key", algorithms: []string{"ssh-kex:mlkem768x25519-sha256", "ssh-hostkey:ssh-rsa"}, level: 0, weakest: 0, assessed: true},
		{name: "short rsa host key", algorithms: []string{"ssh-kex:curve25519-sha256", "ssh-hostkey:rsa-sha2-256:1024"}, level: 0, weakest: 0, assessed: true},
		{name: "pseudo kex markers ignored", algorithms: []string{"ssh-kex:curve25519-sha256", "ssh-kex:kex-strict-s-v00@openssh.com", "ssh-kex:ext-info-s"}, level: 1, weakest: 1, assessed: true},
		{name: "sha1 mac is only a finding", algorithms: []string{"ssh-kex:mlkem768x25519-sha256", "ssh-mac:hmac-sha1", "ssh-cipher:3des-cbc"}, level: 2, weakest: 2, assessed: true},
		{name: "unknown cipher is only a finding", algorithms: []string{"tls-group:X25519MLKEM768", "tls-cipher:SOMETHING_NEW"}, level: 2, weakest: 2, assessed: true},
		{name: "tls hybrid", algorithms: []string{"tls-proto:TLSv1.3", "tls-group:X25519MLKEM768", "tls-group:X25519", "cert-key:ecdsa:256"}, level: 2, weakest: 1, assessed: true},
		{name: "tls enhanced", algorithms: []string{"tls-proto:TLSv1.3", "tls-group:SecP384r1MLKEM1024"}, level: 3, weakest: 3, assessed: true},
		{name: "tls classical Go names", algorithms: []string{"tls-proto:TLSv1.2", "tls-group:CurveP256", "tls-group:CurveP384", "cert-key:rsa:2048"}, level: 1, weakest: 1, assessed: true},
		{name: "old protocol", algorithms: []string{"tls-proto:TLSv1.1", "tls-group:X25519MLKEM768"}, level: 0, weakest: 0, assessed: true},
		{name: "old protocol without groups", algorithms: []string{"tls-proto:TLSv1.0"}, level: 0, weakest: 0, assessed: true},
		{name: "short rsa certificate", algorithms: []string{"tls-group:X25519MLKEM768", "cert-key:rsa:1024"}, level: 0, weakest: 0, assessed: true},
		{name: "certificate without size", algorithms: []string{"tls-group:X25519MLKEM768", "cert-key:rsa"}, level: 0, weakest: 0, assessed: true},
		{name: "wireguard without psk", algorithms: []string{"wg-psk:absent"}, level: 1, weakest: 1, assessed: true},
		{name: "wireguard psk on every peer", algorithms: []string{"wg-psk:present"}, level: 2, weakest: 2, assessed: true},
		{name: "wireguard mixed peers", algorithms: []string{"wg-psk:present", "wg-psk:absent"}, level: 1, weakest: 1, assessed: true},
		{name: "unknown category", algorithms: []string{"ssh-kex:curve25519-sha256", "quantum:thing"}, level: 0, weakest: 0, assessed: true},
		{name: "malformed entry", algorithms: []string{"ssh-kex:curve25519-sha256", "curve25519-sha256"}, level: 0, weakest: 0, assessed: true},
		{name: "malformed size", algorithms: []string{"tls-group:X25519", "cert-key:rsa:big"}, level: 0, weakest: 0, assessed: true},
		{name: "names are case sensitive", algorithms: []string{"tls-group:x25519mlkem768"}, level: 0, weakest: 0, assessed: true},
		{name: "nothing inspected", algorithms: nil},
		{name: "no key exchange", algorithms: []string{"tls-proto:TLSv1.3", "cert-key:ed25519:256"}},
		{name: "only markers", algorithms: []string{"ssh-kex:ext-info-s"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := table.Classify(inventory.State{Level: 3, Algorithms: tt.algorithms})
			if tt.assessed != (err == nil) || (err != nil && !errors.Is(err, level.ErrNotAssessed)) {
				t.Fatalf("error = %v, assessed want %v", err, tt.assessed)
			}
			if got.Level != tt.level || got.WeakestAccepted != tt.weakest || got.Assessed != tt.assessed {
				t.Errorf("level=%d weakest=%d assessed=%v, want %d %d %v", got.Level, got.WeakestAccepted, got.Assessed, tt.level, tt.weakest, tt.assessed)
			}
			if len(got.Algorithms) != len(tt.algorithms) {
				t.Errorf("verdicts = %d, want %d", len(got.Algorithms), len(tt.algorithms))
			}
		})
	}
}

func TestSupportedAlgorithmsNeverRaiseLevel(t *testing.T) {
	got, err := defaultTable(t).Classify(inventory.State{
		Algorithms:          []string{"ssh-kex:curve25519-sha256"},
		SupportedAlgorithms: []string{"ssh-kex:mlkem1024nistp384-sha384"},
	})
	if err != nil || got.Level != 1 {
		t.Fatalf("level = %d, err = %v", got.Level, err)
	}
}

func TestVerdicts(t *testing.T) {
	got, err := defaultTable(t).Classify(inventory.State{Algorithms: []string{"ssh-kex:curve25519-sha256", "ssh-mac:hmac-sha1", "ssh-kex:nope", "ssh-kex:ext-info-s"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []level.Verdict{
		{Algorithm: "ssh-kex:curve25519-sha256", Category: "ssh-kex", Name: "curve25519-sha256", Level: 1, Status: level.Allowed, AffectsLevel: true},
		{Algorithm: "ssh-mac:hmac-sha1", Category: "ssh-mac", Name: "hmac-sha1", Status: level.Forbidden},
		{Algorithm: "ssh-kex:nope", Category: "ssh-kex", Name: "nope", Status: level.Unknown, AffectsLevel: true},
		{Algorithm: "ssh-kex:ext-info-s", Category: "ssh-kex", Name: "ext-info-s", Status: level.Ignored},
	}
	for i := range want {
		if got.Algorithms[i] != want[i] {
			t.Errorf("verdict %d = %+v, want %+v", i, got.Algorithms[i], want[i])
		}
	}
}

func TestZeroTableNeverRaisesLevel(t *testing.T) {
	got, err := level.Table{}.Classify(inventory.State{Algorithms: []string{"ssh-kex:mlkem768x25519-sha256"}})
	if err != nil || got.Level != 0 {
		t.Fatalf("level = %d, err = %v", got.Level, err)
	}
}

func FuzzClassify(f *testing.F) {
	for _, s := range []string{"ssh-kex:curve25519-sha256", "cert-key:rsa:99999999999999999999", "::::", "wg-psk:", ""} {
		f.Add(s)
	}
	table := defaultTable(f)
	f.Fuzz(func(t *testing.T, s string) {
		got, _ := table.Classify(inventory.State{Algorithms: []string{"ssh-kex:curve25519-sha256", s}})
		if got.Level < 0 || got.Level > 3 || got.WeakestAccepted > got.Level {
			t.Fatalf("%q: level %d weakest %d", s, got.Level, got.WeakestAccepted)
		}
		// Only an entry listed in the table may raise the level.
		category, rest, _ := strings.Cut(s, ":")
		name, _, _ := strings.Cut(rest, ":")
		if _, listed := table.Lookup(category, name); got.Level > 1 && !listed {
			t.Fatalf("%q raised the level to %d", s, got.Level)
		}
	})
}
