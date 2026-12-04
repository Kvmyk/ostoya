package audit

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestScanVisitsVerifiedEntriesInOrder(t *testing.T) {
	tl := newTestLog(t, 4)
	var actions []string
	res, err := Scan(context.Background(), tl.path, tl.head, tl.key.trusted(), func(e Entry) error {
		if e.Sig == nil || e.Data["apply_id"] != "a1" {
			t.Fatalf("entry %d is incomplete", e.Seq)
		}
		actions = append(actions, e.Action)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Entries != 4 || !res.HeadChecked {
		t.Fatalf("result = %+v", res)
	}
	want := []string{"step-0", "step-1", "step-2", "step-3"}
	if len(actions) != len(want) {
		t.Fatalf("actions = %v, want %v", actions, want)
	}
	for i := range want {
		if actions[i] != want[i] {
			t.Fatalf("actions = %v, want %v", actions, want)
		}
	}
}

func TestScanFailsOnTamperedLog(t *testing.T) {
	tl := newTestLog(t, 3)
	lines := tl.lines(t)
	lines[1] = bytes.Replace(lines[1], []byte("step-1"), []byte("step-9"), 1)
	tl.writeLog(t, joinLines(lines))
	seen := 0
	_, err := Scan(context.Background(), tl.path, tl.head, tl.key.trusted(), func(Entry) error {
		seen++
		return nil
	})
	if !errors.Is(err, ErrSignature) {
		t.Fatalf("error = %v, want ErrSignature", err)
	}
	if seen != 1 {
		t.Fatalf("fn saw %d entries, want only the one before the tampered line", seen)
	}
}

func TestScanFailsOnTruncatedLog(t *testing.T) {
	tl := newTestLog(t, 3)
	lines := tl.lines(t)
	tl.writeLog(t, joinLines(lines[:2]))
	_, err := Scan(context.Background(), tl.path, tl.head, tl.key.trusted(), func(Entry) error { return nil })
	if !errors.Is(err, ErrTruncated) {
		t.Fatalf("error = %v, want ErrTruncated", err)
	}
}

func TestScanStopsOnCallbackError(t *testing.T) {
	tl := newTestLog(t, 3)
	stop := errors.New("stop")
	seen := 0
	_, err := Scan(context.Background(), tl.path, tl.head, tl.key.trusted(), func(Entry) error {
		seen++
		return stop
	})
	if !errors.Is(err, stop) || seen != 1 {
		t.Fatalf("error = %v after %d entries, want stop after 1", err, seen)
	}
}

func TestScanMissingLog(t *testing.T) {
	k := newTestKey(t)
	_, err := Scan(context.Background(), filepath.Join(t.TempDir(), "none.jsonl"), "", k.trusted(), nil)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("error = %v, want os.ErrNotExist", err)
	}
}
