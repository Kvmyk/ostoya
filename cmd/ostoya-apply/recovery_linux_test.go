package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidatorFailureRestoresBeforeReply(t *testing.T) {
	h := fixture(t.TempDir())
	target := filepath.Join(h.root, services["nginx"].path)
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		t.Fatal(err)
	}
	content := strings.Replace(nginxTemplate, "%s", "TLSv1.3", 1)
	content = strings.Replace(content, "%s", "X25519MLKEM768", 1)
	const id = "00000000000000000000000000000001"
	calls := 0
	h.action = func(ctx context.Context, s, v string) error {
		calls++
		if calls == 1 {
			return errors.New("private service diagnostics")
		}
		return nil
	}
	for _, args := range [][]string{{"backup", "nginx", id}, {"arm", "nginx", id, "15"}, {"stage", "nginx", id, digest([]byte(content))}} {
		if r, n := h.run(context.Background(), args, []byte(content)); n != 0 {
			t.Fatal(r)
		}
	}
	r, n := h.run(context.Background(), []string{"validate", "nginx", id}, nil)
	if n != 3 || r.State != "rolled-back" || calls != 3 {
		t.Fatal(r, n, calls)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("unexpected managed file")
	}
	b, err := json.Marshal(r)
	if err != nil || strings.Contains(string(b), "private") {
		t.Fatal("unsafe response")
	}
}

func TestConfirmedTransactionFencesTimer(t *testing.T) {
	h := fixture(t.TempDir())
	s := services["sshd"]
	target := filepath.Join(h.root, s.path)
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		t.Fatal(err)
	}
	const id = "00000000000000000000000000000001"
	const next = "00000000000000000000000000000002"
	data := []byte(strings.Replace(s.template, "%s", "mlkem768x25519-sha256", 1))
	for _, args := range [][]string{{"backup", "sshd", id}, {"arm", "sshd", id, "15"}, {"stage", "sshd", id, digest(data)}, {"validate", "sshd", id}, {"reload", "sshd", id}, {"confirm", "sshd", id}, {"backup", "sshd", next}} {
		if r, n := h.run(context.Background(), args, data); n != 0 {
			t.Fatal(r)
		}
	}
	h.now = func() time.Time { return time.Now().Add(time.Hour) }
	if _, n := h.run(context.Background(), []string{"expire", "sshd", id}, nil); n != 4 {
		t.Fatal("stale timer accepted")
	}
	got, err := readFile(target)
	if err != nil || string(got) != string(data) {
		t.Fatal("confirmed file lost")
	}
}

func TestRejectLinkedBackup(t *testing.T) {
	h := fixture(t.TempDir())
	target := filepath.Join(h.root, services["sshd"].path)
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", target); err != nil {
		t.Fatal(err)
	}
	if _, n := h.run(context.Background(), []string{"backup", "sshd", "00000000000000000000000000000000"}, nil); n != 1 {
		t.Fatal("accepted linked backup")
	}
}

func TestK2TemplatesMatch(t *testing.T) {
	for name, s := range services {
		b, err := readFile(filepath.Join("../../internal/crypto/plugins", name, "templates", filepath.Base(s.path)))
		if err != nil || string(b) != s.template {
			t.Errorf("%s template differs from K2", name)
		}
	}
}
