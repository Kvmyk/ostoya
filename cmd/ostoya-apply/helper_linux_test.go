//go:build linux

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTransaction(t *testing.T) {
	for _, existed := range []bool{false, true} {
		root := t.TempDir()
		h := fixture(root)
		service := services["sshd"]
		target := filepath.Join(root, service.path)
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			t.Fatal(err)
		}
		before := strings.Replace(service.template, "%s", "curve25519-sha256", 1)
		after := strings.Replace(service.template, "%s", "mlkem768x25519-sha256", 1)
		if existed {
			if err := os.WriteFile(target, []byte(before), 0600); err != nil {
				t.Fatal(err)
			}
		}
		id := "abcdef0123456789abcdef0123456789"
		call := func(want int, verb string, extra ...string) {
			t.Helper()
			r, code := h.run(context.Background(), append([]string{verb, "sshd", id}, extra...), []byte(after))
			if code != want {
				t.Fatalf("%s: got %+v exit %d, want %d", verb, r, code, want)
			}
		}
		call(0, "backup")
		call(5, "stage", digest([]byte(after)))
		call(0, "arm", "10")
		call(5, "stage", strings.Repeat("0", 64))
		call(0, "stage", digest([]byte(after)))
		call(0, "validate")
		call(0, "reload")
		h.now = func() time.Time { return time.Now().Add(time.Hour) }
		call(6, "confirm")
		call(0, "rollback")
		data, err := readFile(target)
		if existed && (err != nil || string(data) != before) || !existed && !os.IsNotExist(err) {
			t.Fatal("original not restored")
		}
	}
}

func TestRejectForeignContent(t *testing.T) {
	for _, s := range services {
		for _, v := range []string{"private-key-material", "x\ninclude /tmp/file", "", strings.Repeat("a", 17000)} {
			if s.valid([]byte(strings.ReplaceAll(s.template, "%s", v))) {
				t.Fatal("accepted foreign content")
			}
		}
	}
}

func fixture(root string) helper {
	return helper{root: root, now: time.Now, arm: func(context.Context, string, string, time.Time) (string, error) { return "detached", nil }, action: func(context.Context, string, string) error { return nil }}
}
