package audit

import (
	"bytes"
	"context"
	"testing"

	"github.com/Kvmyk/ostoya/internal/core/signing"
)

// FuzzVerify checks that Verify never panics and never accepts input that
// differs from a valid log unless the input is itself that valid log.
func FuzzVerify(f *testing.F) {
	k, err := signing.GenerateKey()
	if err != nil {
		f.Fatal(err)
	}
	valid, err := buildLog(k, 3)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid)
	f.Add([]byte{})
	f.Add([]byte("\n"))
	f.Add([]byte(`{"v":1}` + "\n"))
	f.Add(valid[:len(valid)/2])
	trusted := []signing.PublicKey{k.Public()}
	f.Fuzz(func(t *testing.T, data []byte) {
		res, err := Verify(context.Background(), bytes.NewReader(data), trusted, nil)
		if err != nil {
			return
		}
		// Accepted input must be a prefix of the valid log (chain-only
		// verification cannot see tail truncation) made of whole lines.
		if !bytes.HasPrefix(valid, data) {
			t.Fatalf("accepted %d bytes that are not a prefix of the valid log", len(data))
		}
		lines := bytes.Count(data, []byte("\n"))
		if lines < 0 || uint64(lines) != res.Entries {
			t.Fatalf("entry count %d does not match %d lines", res.Entries, lines)
		}
	})
}
