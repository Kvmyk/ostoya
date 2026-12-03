//go:build linux

package audit

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// The log file descriptor is write-only and opened with O_APPEND, so every
// write lands at the end of the file whatever the current offset is.
func TestLogOpenedAppendOnly(t *testing.T) {
	tl := newTestLog(t, 0)
	w, err := Open(context.Background(), tl.path, tl.key.key, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	raw, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", w.f.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	var flags int64 = -1
	for _, line := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(line, "flags:"); ok {
			flags, err = strconv.ParseInt(strings.TrimSpace(v), 8, 64)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if flags < 0 {
		t.Fatal("no flags in fdinfo")
	}
	if flags&syscall.O_APPEND == 0 {
		t.Fatalf("log not opened with O_APPEND (flags %o)", flags)
	}
	if flags&syscall.O_ACCMODE != syscall.O_WRONLY {
		t.Fatalf("log not opened write-only (flags %o)", flags)
	}
}

func TestLogAndHeadMode0600(t *testing.T) {
	tl := newTestLog(t, 2)
	for _, p := range []string{tl.path, tl.head} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != 0o600 {
			t.Fatalf("%s mode %o, want 600", p, got)
		}
	}
	entries, err := os.ReadDir(tl.dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("leftover temporary files: %v", entries)
	}
}
