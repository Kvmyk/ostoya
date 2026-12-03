package audit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestReopenContinuesChain(t *testing.T) {
	tl := newTestLog(t, 3)
	w, err := Open(context.Background(), tl.path, tl.key.key, Options{Now: fixedClock()})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	e, err := w.Append(context.Background(), Event{Actor: "ostoya", Action: "after-reopen"})
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	if e.Seq != 3 {
		t.Fatalf("seq after reopen %d, want 3", e.Seq)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	res, err := VerifyFile(context.Background(), tl.path, tl.head, tl.key.trusted())
	if err != nil || res.Entries != 4 {
		t.Fatalf("VerifyFile: %+v %v", res, err)
	}
}

// The writer refuses to extend a log that does not verify, so tampering
// cannot be buried under new entries.
func TestOpenRefusesTamperedLog(t *testing.T) {
	cases := map[string]struct {
		mutate func(t *testing.T, tl testLog)
		want   error
	}{
		"modified": {func(t *testing.T, tl testLog) {
			lines := tl.lines(t)
			lines[1][30] ^= 0x01
			tl.writeLog(t, joinLines(lines))
		}, nil},
		"deleted": {func(t *testing.T, tl testLog) {
			tl.writeLog(t, joinLines(slices.Delete(tl.lines(t), 1, 2)))
		}, ErrSequence},
		"reordered": {func(t *testing.T, tl testLog) {
			lines := tl.lines(t)
			lines[0], lines[1] = lines[1], lines[0]
			tl.writeLog(t, joinLines(lines))
		}, ErrSequence},
		"tail truncated": {func(t *testing.T, tl testLog) {
			tl.writeLog(t, joinLines(tl.lines(t)[:2]))
		}, ErrTruncated},
		"log removed": {func(t *testing.T, tl testLog) {
			if err := os.Remove(tl.path); err != nil {
				t.Fatal(err)
			}
		}, ErrTruncated},
		"head removed": {func(t *testing.T, tl testLog) {
			if err := os.Remove(tl.head); err != nil {
				t.Fatal(err)
			}
		}, ErrHeadMissing},
		"partial last line": {func(t *testing.T, tl testLog) {
			raw := joinLines(tl.lines(t))
			tl.writeLog(t, raw[:len(raw)-10])
		}, ErrMalformed},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			tl := newTestLog(t, 3)
			c.mutate(t, tl)
			mutated, _ := os.ReadFile(tl.path)
			w, err := Open(context.Background(), tl.path, tl.key.key, Options{})
			if err == nil {
				_ = w.Close()
				t.Fatal("Open accepted a tampered log")
			}
			if c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			after, _ := os.ReadFile(tl.path)
			if string(after) != string(mutated) {
				t.Fatal("Open modified a log it refused")
			}
			tl.key.assertNotIn(t, "open error", []byte(err.Error()))
		})
	}
}

func TestOpenRefusesLogOfAnotherKey(t *testing.T) {
	tl := newTestLog(t, 2)
	other := newTestKey(t)
	if _, err := Open(context.Background(), tl.path, other.key, Options{}); !errors.Is(err, ErrSignature) {
		t.Fatalf("got %v, want ErrSignature", err)
	}
}

// A crash between appending a line and replacing the head leaves the log one
// entry ahead of the head. Open accepts that and moves the head forward.
func TestOpenRecoversHeadOneBehind(t *testing.T) {
	tl := newTestLog(t, 2)
	oldHead, err := os.ReadFile(tl.head)
	if err != nil {
		t.Fatal(err)
	}
	w, err := Open(context.Background(), tl.path, tl.key.key, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(context.Background(), Event{Actor: "ostoya", Action: "third"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tl.head, oldHead, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := VerifyFile(context.Background(), tl.path, tl.head, tl.key.trusted())
	if err != nil || res.BeyondHead != 1 {
		t.Fatalf("VerifyFile: %+v %v", res, err)
	}
	w, err = Open(context.Background(), tl.path, tl.key.key, Options{})
	if err != nil {
		t.Fatalf("Open with stale head: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if h := tl.readHead(t); h.Seq != 2 {
		t.Fatalf("head seq %d after recovery, want 2", h.Seq)
	}
}

func TestAppendValidatesEvent(t *testing.T) {
	tl := newTestLog(t, 0)
	w, err := Open(context.Background(), tl.path, tl.key.key, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	bad := map[string]Event{
		"no actor":        {Action: "x"},
		"no action":       {Actor: "x"},
		"bad utf8 target": {Actor: "x", Action: "y", Target: "\xff"},
		"bad utf8 key":    {Actor: "x", Action: "y", Data: map[string]string{"\xfe": "v"}},
		"bad utf8 value":  {Actor: "x", Action: "y", Data: map[string]string{"k": "\xfe"}},
		"too large":       {Actor: "x", Action: "y", Data: map[string]string{"k": strings.Repeat("a", MaxLineSize)}},
	}
	for name, ev := range bad {
		if _, err := w.Append(context.Background(), ev); !errors.Is(err, ErrInvalidEvent) {
			t.Fatalf("%s: got %v, want ErrInvalidEvent", name, err)
		}
	}
	info, err := os.Stat(tl.path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 0 {
		t.Fatal("rejected events reached the log")
	}
}

func TestAppendCopiesData(t *testing.T) {
	tl := newTestLog(t, 0)
	w, err := Open(context.Background(), tl.path, tl.key.key, Options{})
	if err != nil {
		t.Fatal(err)
	}
	data := map[string]string{"k": "v"}
	e, err := w.Append(context.Background(), Event{Actor: "a", Action: "b", Data: data})
	if err != nil {
		t.Fatal(err)
	}
	data["k"] = "changed"
	if e.Data["k"] != "v" {
		t.Fatal("entry shares the caller's map")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAppendAfterCloseAndCancel(t *testing.T) {
	tl := newTestLog(t, 0)
	w, err := Open(context.Background(), tl.path, tl.key.key, Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := w.Append(ctx, Event{Actor: "a", Action: "b"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: got %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(context.Background(), Event{Actor: "a", Action: "b"}); !errors.Is(err, ErrClosed) {
		t.Fatalf("after close: got %v, want ErrClosed", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestOpenRejectsMissingKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if _, err := Open(context.Background(), path, nil, Options{}); err == nil {
		t.Fatal("Open without a key succeeded")
	}
}

func TestConcurrentAppends(t *testing.T) {
	tl := newTestLog(t, 0)
	w, err := Open(context.Background(), tl.path, tl.key.key, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 5 {
				if _, err := w.Append(context.Background(), Event{Actor: fmt.Sprint(g), Action: fmt.Sprint(i)}); err != nil {
					t.Errorf("Append: %v", err)
				}
			}
		})
	}
	wg.Wait()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	res, err := VerifyFile(context.Background(), tl.path, tl.head, tl.key.trusted())
	if err != nil || res.Entries != 40 {
		t.Fatalf("VerifyFile: %+v %v", res, err)
	}
}

// The writer offers no way to rewrite, truncate or seek the log.
func TestWriterAPIIsAppendOnly(t *testing.T) {
	typ := reflect.TypeFor[*Writer]()
	var names []string
	for m := range typ.Methods() {
		names = append(names, m.Name)
	}
	if want := []string{"Append", "Close"}; !slices.Equal(names, want) {
		t.Fatalf("Writer methods %v, want only %v", names, want)
	}
}

// Invariant 2: key material never reaches the log or the head.
func TestLogAndHeadContainNoKeyMaterial(t *testing.T) {
	tl := newTestLog(t, 0)
	w, err := Open(context.Background(), tl.path, tl.key.key, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(context.Background(), Event{
		Actor:  "ostoya",
		Action: "key-loaded",
		Data:   map[string]string{"key": fmt.Sprint(tl.key.key), "key_v": fmt.Sprintf("%#v", *tl.key.key)},
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{tl.path, tl.head} {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		tl.key.assertNotIn(t, filepath.Base(p), raw)
	}
}
