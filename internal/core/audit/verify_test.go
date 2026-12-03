package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestAppendAndVerify(t *testing.T) {
	tl := newTestLog(t, 5)
	res, err := VerifyFile(context.Background(), tl.path, tl.head, tl.key.trusted())
	if err != nil {
		t.Fatalf("VerifyFile: %v", err)
	}
	if res.Entries != 5 || !res.HeadChecked || res.BeyondHead != 0 {
		t.Fatalf("unexpected result %+v", res)
	}
}

func TestEmptyLogVerifies(t *testing.T) {
	res, err := verifyBytes(nil, newTestKey(t).trusted(), nil)
	if err != nil || res.Entries != 0 {
		t.Fatalf("empty log: %+v, %v", res, err)
	}
}

// The line format is shared with schemas/audit-entry.json; keep it exact.
func TestEntryWireFormat(t *testing.T) {
	tl := newTestLog(t, 2)
	lines := tl.lines(t)
	wantKeys := []string{"action", "actor", "data", "key_id", "prev", "seq", "sig", "target", "time", "v"}
	for i, line := range lines {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(line, &m); err != nil {
			t.Fatalf("line %d is not JSON: %v", i+1, err)
		}
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		if !slices.Equal(keys, wantKeys) {
			t.Fatalf("line %d keys %v, want %v", i+1, keys, wantKeys)
		}
		var sig map[string]string
		if err := json.Unmarshal(m["sig"], &sig); err != nil || len(sig) != 2 {
			t.Fatalf("sig object: %v %v", sig, err)
		}
		ed, err := base64.StdEncoding.DecodeString(sig["ed25519"])
		if err != nil || len(ed) != ed25519.SignatureSize {
			t.Fatalf("ed25519 part: len %d, %v", len(ed), err)
		}
		ml, err := base64.StdEncoding.DecodeString(sig["mldsa65"])
		if err != nil || len(ml) != mldsa.MLDSA65SignatureSize {
			t.Fatalf("mldsa65 part: len %d, %v", len(ml), err)
		}
		e := mustEntry(t, line)
		if e.V != 1 || e.Seq != uint64(i) || e.KeyID != tl.key.key.Public().ID() {
			t.Fatalf("line %d: v=%d seq=%d key_id=%s", i+1, e.V, e.Seq, e.KeyID)
		}
		if !strings.HasSuffix(e.Time, "Z") {
			t.Fatalf("time %q is not UTC", e.Time)
		}
	}
	if got := mustEntry(t, lines[0]).Prev; got != GenesisHash || len(got) != 64 {
		t.Fatalf("first prev %q, want 64 zeros", got)
	}
	sum := sha256.Sum256(bytes.TrimSuffix(lines[0], []byte("\n")))
	if got := mustEntry(t, lines[1]).Prev; got != hex.EncodeToString(sum[:]) {
		t.Fatalf("second prev %q is not SHA-256 of the first line", got)
	}
}

// Invariant 6: a changed entry is detected.
func TestVerifyDetectsModifiedEntry(t *testing.T) {
	tl := newTestLog(t, 5)
	lines := tl.lines(t)
	lines[2] = bytes.Replace(lines[2], []byte(`"action":"step-2"`), []byte(`"action":"step-X"`), 1)
	_, err := verifyBytes(joinLines(lines), tl.key.trusted(), nil)
	if !errors.Is(err, ErrSignature) || errLine(err) != 3 {
		t.Fatalf("got %v (line %d), want ErrSignature at line 3", err, errLine(err))
	}
}

func TestVerifyDetectsModifiedData(t *testing.T) {
	tl := newTestLog(t, 3)
	lines := tl.lines(t)
	lines[1] = bytes.Replace(lines[1], []byte(`"apply_id":"a1"`), []byte(`"apply_id":"a2"`), 1)
	if _, err := verifyBytes(joinLines(lines), tl.key.trusted(), nil); !errors.Is(err, ErrSignature) {
		t.Fatalf("got %v, want ErrSignature", err)
	}
}

// Invariant 6: a deleted entry is detected.
func TestVerifyDetectsDeletedEntry(t *testing.T) {
	tl := newTestLog(t, 5)
	lines := tl.lines(t)
	lines = slices.Delete(lines, 2, 3)
	_, err := verifyBytes(joinLines(lines), tl.key.trusted(), nil)
	if !errors.Is(err, ErrSequence) || errLine(err) != 3 {
		t.Fatalf("got %v (line %d), want ErrSequence at line 3", err, errLine(err))
	}
}

func TestVerifyDetectsDeletedFirstEntry(t *testing.T) {
	tl := newTestLog(t, 3)
	lines := tl.lines(t)[1:]
	if _, err := verifyBytes(joinLines(lines), tl.key.trusted(), nil); !errors.Is(err, ErrSequence) {
		t.Fatalf("got %v, want ErrSequence", err)
	}
}

// Invariant 6: reordered entries are detected.
func TestVerifyDetectsReorderedEntries(t *testing.T) {
	tl := newTestLog(t, 5)
	lines := tl.lines(t)
	lines[1], lines[2] = lines[2], lines[1]
	_, err := verifyBytes(joinLines(lines), tl.key.trusted(), nil)
	if !errors.Is(err, ErrSequence) || errLine(err) != 2 {
		t.Fatalf("got %v (line %d), want ErrSequence at line 2", err, errLine(err))
	}
}

func TestVerifyDetectsDuplicatedEntry(t *testing.T) {
	tl := newTestLog(t, 3)
	lines := tl.lines(t)
	lines = slices.Insert(lines, 2, lines[1])
	if _, err := verifyBytes(joinLines(lines), tl.key.trusted(), nil); !errors.Is(err, ErrSequence) {
		t.Fatalf("got %v, want ErrSequence", err)
	}
}

// An entry from another, validly signed log cannot be spliced in.
func TestVerifyDetectsSplicedEntry(t *testing.T) {
	tl := newTestLog(t, 3)
	lines := tl.lines(t)
	e := mustEntry(t, lines[2])
	e.Action = "forged"
	e.Prev = GenesisHash
	forged := resign(t, tl.key.key, e)
	lines = append(lines[:2], forged)
	if _, err := verifyBytes(joinLines(lines), tl.key.trusted(), nil); !errors.Is(err, ErrChain) {
		t.Fatalf("got %v, want ErrChain", err)
	}
}

// Even a holder of the key who rewrites one entry breaks the chain at the next one.
func TestVerifyDetectsResignedEntry(t *testing.T) {
	tl := newTestLog(t, 4)
	lines := tl.lines(t)
	e := mustEntry(t, lines[1])
	e.Action = "rewritten"
	lines[1] = resign(t, tl.key.key, e)
	_, err := verifyBytes(joinLines(lines), tl.key.trusted(), nil)
	if !errors.Is(err, ErrChain) || errLine(err) != 3 {
		t.Fatalf("got %v (line %d), want ErrChain at line 3", err, errLine(err))
	}
}

func TestVerifyRejectsUntrustedKey(t *testing.T) {
	tl := newTestLog(t, 2)
	raw := joinLines(tl.lines(t))
	if _, err := verifyBytes(raw, newTestKey(t).trusted(), nil); !errors.Is(err, ErrSignature) || errLine(err) != 1 {
		t.Fatalf("got %v, want ErrSignature at line 1", err)
	}
	if _, err := verifyBytes(raw, nil, nil); err == nil {
		t.Fatal("verified without trusted keys")
	}
}

func TestVerifyRejectsEntryResignedByOtherKey(t *testing.T) {
	tl := newTestLog(t, 2)
	other := newTestKey(t)
	lines := tl.lines(t)
	e := mustEntry(t, lines[1])
	e.KeyID = other.key.Public().ID()
	lines[1] = resign(t, other.key, e)
	if _, err := verifyBytes(joinLines(lines), tl.key.trusted(), nil); !errors.Is(err, ErrSignature) {
		t.Fatalf("got %v, want ErrSignature", err)
	}
}

// Invariant 5 applied to the log: unsigned and half-signed entries are rejected.
func TestVerifyRejectsMissingSignatureParts(t *testing.T) {
	cases := map[string]func(e *Entry){
		"no sig":      func(e *Entry) { e.Sig = nil },
		"no ed25519":  func(e *Entry) { e.Sig.Ed25519 = nil },
		"no mldsa65":  func(e *Entry) { e.Sig.MLDSA65 = nil },
		"empty parts": func(e *Entry) { e.Sig = &Sig{} },
		"no key id":   func(e *Entry) { e.KeyID = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			tl := newTestLog(t, 2)
			lines := tl.lines(t)
			e := mustEntry(t, lines[1])
			mutate(&e)
			line, err := json.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			lines[1] = line
			_, err = verifyBytes(joinLines(lines), tl.key.trusted(), nil)
			if !errors.Is(err, ErrSignature) && !errors.Is(err, ErrMalformed) {
				t.Fatalf("got %v, want rejection", err)
			}
			if err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestVerifyRejectsNonCanonicalLines(t *testing.T) {
	tl := newTestLog(t, 2)
	base := tl.lines(t)
	l1 := bytes.TrimSuffix(base[1], []byte("\n"))
	cases := map[string][]byte{
		"leading space":   append([]byte(" "), l1...),
		"trailing space":  append(bytes.Clone(l1), ' '),
		"extra field":     bytes.Replace(l1, []byte(`{"v":1,`), []byte(`{"v":1,"x":1,`), 1),
		"duplicate field": bytes.Replace(l1, []byte(`{"v":1,`), []byte(`{"v":1,"v":1,`), 1),
		"upper-case key":  bytes.Replace(l1, []byte(`"seq":`), []byte(`"SEQ":`), 1),
		"two objects":     append(bytes.Clone(l1), l1...),
		"empty line":      {},
		"not json":        []byte("hello"),
		"null data":       bytes.Replace(l1, []byte(`"data":{"apply_id":"a1","i":"1"}`), []byte(`"data":null`), 1),
		"wrong version":   bytes.Replace(l1, []byte(`{"v":1,`), []byte(`{"v":2,`), 1),
	}
	for name, line := range cases {
		t.Run(name, func(t *testing.T) {
			lines := [][]byte{base[0], line}
			_, err := verifyBytes(joinLines(lines), tl.key.trusted(), nil)
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("got %v, want ErrMalformed", err)
			}
		})
	}
}

func TestVerifyRejectsUnterminatedLastLine(t *testing.T) {
	tl := newTestLog(t, 2)
	raw := joinLines(tl.lines(t))
	if _, err := verifyBytes(raw[:len(raw)-1], tl.key.trusted(), nil); !errors.Is(err, ErrMalformed) {
		t.Fatalf("got %v, want ErrMalformed", err)
	}
	if _, err := verifyBytes(raw[:len(raw)-40], tl.key.trusted(), nil); !errors.Is(err, ErrMalformed) {
		t.Fatalf("partial line: got %v, want ErrMalformed", err)
	}
}

func TestVerifyRejectsOversizedLine(t *testing.T) {
	big := append(bytes.Repeat([]byte("a"), MaxLineSize+10), '\n')
	if _, err := verifyBytes(big, newTestKey(t).trusted(), nil); !errors.Is(err, ErrMalformed) {
		t.Fatalf("got %v, want ErrMalformed", err)
	}
}

// Every single-byte change in the log is detected. All bytes outside the
// base64 signature values are flipped; inside them every 13th byte is (each
// signature byte is covered by the signature check anyway, and flipping all
// ~9000 of them takes minutes under -race).
func TestVerifyDetectsByteFlips(t *testing.T) {
	tl := newTestLog(t, 2)
	raw := joinLines(tl.lines(t))
	inSig := make([]bool, len(raw))
	offset := 0
	for _, line := range tl.lines(t) {
		start := bytes.Index(line, []byte(`"sig":{"ed25519":"`))
		if start < 0 {
			t.Fatal("no sig in line")
		}
		end := len(bytes.TrimSuffix(line, []byte{'\n'})) - len(`"}}`)
		for i := start + len(`"sig":{"ed25519":"`); i < end; i++ {
			inSig[offset+i] = true
		}
		offset += len(line)
	}
	stride := 13
	if testing.Short() {
		stride = 97
	}
	checked := 0
	for i := range raw {
		if inSig[i] && i%stride != 0 {
			continue
		}
		if testing.Short() && !inSig[i] && i%5 != 0 {
			continue
		}
		mut := bytes.Clone(raw)
		mut[i] ^= 0x01
		if _, err := verifyBytes(mut, tl.key.trusted(), nil); err == nil {
			t.Fatalf("flip at byte %d of %d not detected", i, len(raw))
		}
		checked++
	}
	if checked < 100 {
		t.Fatalf("only %d positions checked", checked)
	}
}

func TestVerifyHonoursContext(t *testing.T) {
	tl := newTestLog(t, 2)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Verify(ctx, bytes.NewReader(joinLines(tl.lines(t))), tl.key.trusted(), nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
}

func TestVerifyErrorsDoNotLeakKeys(t *testing.T) {
	tl := newTestLog(t, 3)
	lines := tl.lines(t)
	lines[1][40] ^= 0x01
	_, err := verifyBytes(joinLines(lines), tl.key.trusted(), nil)
	if err == nil {
		t.Fatal("tampering not detected")
	}
	tl.key.assertNotIn(t, "verify error", []byte(err.Error()))
}
