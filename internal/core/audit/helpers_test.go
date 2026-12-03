package audit

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/signing"
)

// testKey is a key made from random seeds at test time. The seeds are kept so
// that tests can prove they never reach the log, the head or any error.
type testKey struct {
	key    *signing.PrivateKey
	edSeed []byte
	mlSeed []byte
}

func newTestKey(t *testing.T) testKey {
	t.Helper()
	ed := make([]byte, 32)
	ml := make([]byte, 32)
	if _, err := rand.Read(ed); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(ml); err != nil {
		t.Fatal(err)
	}
	k, err := signing.NewPrivateKeyFromSeeds(ed, ml)
	if err != nil {
		t.Fatalf("NewPrivateKeyFromSeeds: %v", err)
	}
	return testKey{key: k, edSeed: ed, mlSeed: ml}
}

func (k testKey) trusted() []signing.PublicKey { return []signing.PublicKey{k.key.Public()} }

func (k testKey) assertNotIn(t *testing.T, where string, data []byte) {
	t.Helper()
	for _, seed := range [][]byte{k.edSeed, k.mlSeed} {
		for _, form := range [][]byte{
			seed,
			[]byte(hex.EncodeToString(seed)),
			[]byte(base64.StdEncoding.EncodeToString(seed)),
			[]byte(base64.RawStdEncoding.EncodeToString(seed)),
			[]byte(base64.URLEncoding.EncodeToString(seed)),
			[]byte(fmt.Sprintf("%v", seed)),
		} {
			if bytes.Contains(data, form) {
				t.Fatalf("%s contains private key material", where)
			}
		}
	}
}

// fixedClock returns increasing timestamps so that tests are reproducible.
func fixedClock() func() time.Time {
	var n atomic.Int64
	base := time.Date(2026, 12, 3, 12, 0, 0, 0, time.FixedZone("CET", 3600))
	return func() time.Time { return base.Add(time.Duration(n.Add(1)) * time.Millisecond) }
}

type testLog struct {
	dir, path, head string
	key             testKey
}

// newTestLog writes n entries with a fresh key and returns the paths.
func newTestLog(t *testing.T, n int) testLog {
	t.Helper()
	dir := t.TempDir()
	tl := testLog{dir: dir, path: filepath.Join(dir, "audit.jsonl"), key: newTestKey(t)}
	tl.head = HeadPathFor(tl.path)
	w, err := Open(context.Background(), tl.path, tl.key.key, Options{Now: fixedClock()})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	for i := range n {
		if _, err := w.Append(context.Background(), Event{
			Actor:  "ostoya",
			Action: fmt.Sprintf("step-%d", i),
			Target: "host-a",
			Data:   map[string]string{"apply_id": "a1", "i": fmt.Sprint(i)},
		}); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return tl
}

func (tl testLog) lines(t *testing.T) [][]byte {
	t.Helper()
	raw, err := os.ReadFile(tl.path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 {
		return nil
	}
	return bytes.SplitAfter(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n"))
}

// joinLines rebuilds a log from lines that may or may not end in '\n'.
func joinLines(lines [][]byte) []byte {
	var b bytes.Buffer
	for _, l := range lines {
		b.Write(bytes.TrimSuffix(l, []byte("\n")))
		b.WriteByte('\n')
	}
	return b.Bytes()
}

func (tl testLog) writeLog(t *testing.T, data []byte) {
	t.Helper()
	if err := os.WriteFile(tl.path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (tl testLog) readHead(t *testing.T) *Head {
	t.Helper()
	raw, err := os.ReadFile(tl.head)
	if err != nil {
		t.Fatal(err)
	}
	h, err := ParseHead(raw, tl.key.trusted())
	if err != nil {
		t.Fatalf("ParseHead: %v", err)
	}
	return h
}

// mustEntry decodes one log line.
func mustEntry(t *testing.T, line []byte) Entry {
	t.Helper()
	e, err := decodeEntry(bytes.TrimSuffix(line, []byte("\n")))
	if err != nil {
		t.Fatalf("decodeEntry: %v", err)
	}
	return e
}

// resign re-signs e with k, as an attacker holding the key could.
func resign(t *testing.T, k *signing.PrivateKey, e Entry) []byte {
	t.Helper()
	line, err := sealEntry(k, e)
	if err != nil {
		t.Fatalf("sealEntry: %v", err)
	}
	return line
}

func verifyBytes(data []byte, trusted []signing.PublicKey, head *Head) (Result, error) {
	return Verify(context.Background(), bytes.NewReader(data), trusted, head)
}

func errLine(err error) int {
	var ve *VerifyError
	if errors.As(err, &ve) {
		return ve.Line
	}
	return -1
}

// buildLog seals n entries in memory, without the writer.
func buildLog(k *signing.PrivateKey, n int) ([]byte, error) {
	var b bytes.Buffer
	prev := GenesisHash
	for i := range n {
		line, err := sealEntry(k, Entry{
			V:      Version,
			Seq:    uint64(i),
			Time:   fmt.Sprintf("2026-12-03T12:00:0%dZ", i),
			Actor:  "fuzz",
			Action: "step",
			Data:   map[string]string{},
			Prev:   prev,
			KeyID:  k.Public().ID(),
		})
		if err != nil {
			return nil, err
		}
		b.Write(line)
		b.WriteByte('\n')
		prev = lineHash(line)
	}
	return b.Bytes(), nil
}

// readInDir reads name through an os.Root on dir, so test file access
// cannot leave the test directory.
func readInDir(t *testing.T, dir, name string) []byte {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	data, err := root.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// writeInDir writes name (mode 0600) through an os.Root on dir.
func writeInDir(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := root.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
