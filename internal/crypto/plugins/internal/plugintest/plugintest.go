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
