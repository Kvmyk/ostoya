package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/Kvmyk/ostoya/internal/core/signing"
)

func TestHeadTracksLastEntry(t *testing.T) {
	tl := newTestLog(t, 3)
	h := tl.readHead(t)
	lines := tl.lines(t)
	if h.V != 1 || h.Seq != 2 || h.Hash != lineHash(bytes.TrimSuffix(lines[2], []byte("\n"))) {
		t.Fatalf("head %+v does not match last entry", h)
	}
	if h.KeyID != tl.key.key.Public().ID() {
		t.Fatalf("head key id %s", h.KeyID)
	}
	raw, err := os.ReadFile(tl.head)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"v", "seq", "hash", "time", "key_id", "sig"} {
		if _, ok := m[k]; !ok {
			t.Fatalf("head lacks %q", k)
		}
	}
	if len(m) != 6 {
		t.Fatalf("head has %d fields, want 6", len(m))
	}
}

// Without a head, tail truncation cannot be detected. This test documents
// the limit of the hash chain (ADR 0002); the head closes it.
func TestTailTruncationUndetectedWithoutHead(t *testing.T) {
	tl := newTestLog(t, 4)
	lines := tl.lines(t)
	res, err := verifyBytes(joinLines(lines[:2]), tl.key.trusted(), nil)
	if err != nil || res.Entries != 2 || res.HeadChecked {
		t.Fatalf("chain-only verify: %+v %v", res, err)
	}
}

func TestTailTruncationDetectedWithHead(t *testing.T) {
	tl := newTestLog(t, 4)
	h := tl.readHead(t)
	lines := tl.lines(t)
	for _, keep := range []int{3, 1, 0} {
		_, err := verifyBytes(joinLines(lines[:keep]), tl.key.trusted(), h)
		if !errors.Is(err, ErrTruncated) {
			t.Fatalf("kept %d of 4: got %v, want ErrTruncated", keep, err)
		}
	}
}

func TestVerifyFileDetectsTruncation(t *testing.T) {
	tl := newTestLog(t, 4)
	tl.writeLog(t, joinLines(tl.lines(t)[:3]))
	if _, err := VerifyFile(context.Background(), tl.path, tl.head, tl.key.trusted()); !errors.Is(err, ErrTruncated) {
		t.Fatalf("got %v, want ErrTruncated", err)
	}
	tl.writeLog(t, nil)
	if _, err := VerifyFile(context.Background(), tl.path, tl.head, tl.key.trusted()); !errors.Is(err, ErrTruncated) {
		t.Fatalf("emptied log: got %v, want ErrTruncated", err)
	}
}

// A key holder who rewrites the last entry keeps the chain valid but not the head.
func TestHeadDetectsReplacedLastEntry(t *testing.T) {
	tl := newTestLog(t, 3)
	h := tl.readHead(t)
	lines := tl.lines(t)
	e := mustEntry(t, lines[2])
	e.Action = "rewritten"
	lines[2] = resign(t, tl.key.key, e)
	raw := joinLines(lines)
	if _, err := verifyBytes(raw, tl.key.trusted(), nil); err != nil {
		t.Fatalf("chain alone should accept a re-signed last entry: %v", err)
	}
	if _, err := verifyBytes(raw, tl.key.trusted(), h); !errors.Is(err, ErrHeadMismatch) {
		t.Fatalf("got %v, want ErrHeadMismatch", err)
	}
}

func TestVerifyFileRequiresHeadForNonEmptyLog(t *testing.T) {
	tl := newTestLog(t, 2)
	if err := os.Remove(tl.head); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(context.Background(), tl.path, tl.head, tl.key.trusted()); !errors.Is(err, ErrHeadMissing) {
		t.Fatalf("got %v, want ErrHeadMissing", err)
	}
	if res, err := VerifyFile(context.Background(), tl.path, "", tl.key.trusted()); err != nil || res.HeadChecked {
		t.Fatalf("chain-only VerifyFile: %+v %v", res, err)
	}
}

func TestParseHeadRejectsTampering(t *testing.T) {
	tl := newTestLog(t, 2)
	raw, err := os.ReadFile(tl.head)
	if err != nil {
		t.Fatal(err)
	}
	h := tl.readHead(t)

	t.Run("modified seq", func(t *testing.T) {
		mut := bytes.Replace(raw, []byte(`"seq":1`), []byte(`"seq":0`), 1)
		if _, err := ParseHead(mut, tl.key.trusted()); !errors.Is(err, ErrSignature) {
			t.Fatalf("got %v, want ErrSignature", err)
		}
	})
	t.Run("untrusted key", func(t *testing.T) {
		if _, err := ParseHead(raw, newTestKey(t).trusted()); !errors.Is(err, ErrSignature) {
			t.Fatalf("got %v, want ErrSignature", err)
		}
	})
	t.Run("unsigned", func(t *testing.T) {
		u := *h
		u.Sig = nil
		b, err := json.Marshal(u)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseHead(b, tl.key.trusted()); err == nil {
			t.Fatal("unsigned head accepted")
		}
	})
	t.Run("signed with audit purpose", func(t *testing.T) {
		u := *h
		u.Sig = nil
		payload, err := json.Marshal(u)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := tl.key.key.Sign(signing.PurposeAudit, payload)
		if err != nil {
			t.Fatal(err)
		}
		u.Sig = &Sig{Ed25519: sig.Ed25519, MLDSA65: sig.MLDSA65}
		b, err := json.Marshal(u)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseHead(b, tl.key.trusted()); !errors.Is(err, ErrSignature) {
			t.Fatalf("got %v, want ErrSignature", err)
		}
	})
	t.Run("extra field", func(t *testing.T) {
		mut := bytes.Replace(raw, []byte(`{"v":1,`), []byte(`{"v":1,"x":0,`), 1)
		if _, err := ParseHead(mut, tl.key.trusted()); !errors.Is(err, ErrMalformed) {
			t.Fatalf("got %v, want ErrMalformed", err)
		}
	})
	t.Run("garbage", func(t *testing.T) {
		if _, err := ParseHead([]byte("{"), tl.key.trusted()); !errors.Is(err, ErrMalformed) {
			t.Fatalf("got %v, want ErrMalformed", err)
		}
	})
}

// An entry signature can never stand in for a head signature, and vice versa.
func TestEntrySignatureIsNotAHeadSignature(t *testing.T) {
	tl := newTestLog(t, 1)
	e := mustEntry(t, tl.lines(t)[0])
	h := Head{V: 1, Seq: 0, Hash: GenesisHash, Time: e.Time, KeyID: e.KeyID, Sig: e.Sig}
	b, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseHead(b, tl.key.trusted()); !errors.Is(err, ErrSignature) {
		t.Fatalf("got %v, want ErrSignature", err)
	}
}
