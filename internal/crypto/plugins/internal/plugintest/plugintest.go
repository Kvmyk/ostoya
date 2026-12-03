// Package plugintest holds test helpers shared by the crypto plugin tests:
// lab fixtures replayed through a fake transport and checks that no private
// key material reaches inventory state or errors.
package plugintest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/core/transport/transporttest"
)

// LeakMarker is embedded in fake private key material. It must never
// appear in State values or error messages.
const LeakMarker = "OSTOYA-TEST-LEAK-MARKER-a2V5"

// PrivateKeyPEM is fake private key material containing LeakMarker.
const PrivateKeyPEM = "-----BEGIN OPENSSH PRIVATE KEY-----\n" + LeakMarker + "\n-----END OPENSSH PRIVATE KEY-----\n"

// Fixture maps a command line to a testdata file and the stream it was
// captured from ("stdout" or "stderr").
type Fixture struct {
	Command transport.Command
	File    string
}

// Fake loads fixtures from dir into a fake transport. The stream is taken
// from the file extension (.stdout or .stderr).
func Fake(t testing.TB, dir string, fixtures []Fixture) *transporttest.Fake {
	t.Helper()
	f := &transporttest.Fake{Responses: map[string]transport.Result{}}
	for _, fx := range fixtures {
		b, err := os.ReadFile(filepath.Join(dir, fx.File)) // #nosec G304 -- test fixture path.
		if err != nil {
			t.Fatal(err)
		}
		var r transport.Result
		if strings.HasSuffix(fx.File, ".stderr") {
			r.Stderr = b
		} else {
			r.Stdout = b
		}
		f.Responses[fx.Command.String()] = r
	}
	return f
}

// PoisonOutputs appends fake private key material to every response.
func PoisonOutputs(f *transporttest.Fake) {
	for k, r := range f.Responses {
		r.Stdout = append(append([]byte{}, r.Stdout...), PrivateKeyPEM...)
		r.Stderr = append(append([]byte{}, r.Stderr...), PrivateKeyPEM...)
		f.Responses[k] = r
	}
}

// AssertNoKeyMaterial fails if v (marshalled to JSON) or err mentions the secret
// marker or a private key header.
func AssertNoKeyMaterial(t testing.TB, v any, err error) {
	t.Helper()
	b, mErr := json.Marshal(v)
	if mErr != nil {
		t.Fatal(mErr)
	}
	for _, s := range []string{string(b), errString(err)} {
		if strings.Contains(s, LeakMarker) || strings.Contains(s, "PRIVATE KEY") {
			t.Fatalf("private key material leaked: %s", s)
		}
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// Contains reports whether list contains s.
func Contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// HasPrefix reports whether some element of list starts with prefix.
func HasPrefix(list []string, prefix string) bool {
	for _, x := range list {
		if strings.HasPrefix(x, prefix) {
			return true
		}
	}
	return false
}

// Profile returns the baseline profile of SPEC section 7, built in code for
// tests. hostKeys uses the key type spelling of the SPEC example; plugins
// also accept level table names such as "ssh-ed25519".
func Profile() policy.Profile {
	return policy.Profile{
		APIVersion: "ostoya.dev/v1",
		Kind:       "CryptoProfile",
		Metadata:   policy.Metadata{Name: "baseline-test", Version: 1, Issued: "2026-12-03", Sources: []string{"https://www.openssh.org/pq.html"}},
		Spec: policy.Settings{
			MinimumLevel: 2,
			TLS:          policy.TLS{Protocols: []string{"TLSv1.3"}, Groups: []string{"X25519MLKEM768", "X25519"}},
			SSH: policy.SSH{
				Kex:      []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"},
				HostKeys: []string{"ed25519"},
			},
			WireGuard:    policy.WireGuard{RequirePSK: true, PSKRotationDays: 30},
			Certificates: policy.Certificates{KeyType: "ecdsa-p384", MaxLifetimeDays: 90},
		},
	}
}

// ManagedAbsent answers the managed file check for path: every parent
// directory exists and is safe, the file does not exist.
func ManagedAbsent(f *transporttest.Fake, path string) {
	args := []string{"-c", "%n|%F|%u|%a|%s", "--", "/"}
	var out strings.Builder
	out.WriteString("/|directory|0|755|4096\n")
	cur := ""
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, p := range parts {
		cur += "/" + p
		args = append(args, cur)
		if i < len(parts)-1 {
			out.WriteString(cur + "|directory|0|755|4096\n")
		}
	}
	f.Responses[transport.Command{Path: "/usr/bin/stat", Args: args}.String()] = transport.Result{Stdout: []byte(out.String()), ExitCode: 1}
}
