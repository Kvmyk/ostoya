package hostcmd

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/core/transport/transporttest"
)

func TestPrefixedDropsInvalidAndDuplicateNames(t *testing.T) {
	got := Prefixed("ssh-kex", []string{"curve25519-sha256", "", "a:b", "a b", "x;y", "curve25519-sha256", "X25519MLKEM768"})
	want := []string{"ssh-kex:curve25519-sha256", "ssh-kex:X25519MLKEM768"}
	if !slices.Equal(got, want) {
		t.Fatalf("Prefixed = %q, want %q", got, want)
	}
}

// Invariant 2: output containing private key material is discarded and the
// error does not quote it.
func TestOutputWithPrivateKeyIsDiscarded(t *testing.T) {
	secret := "-----BEGIN OPENSSH PRIVATE KEY-----\nc2VjcmV0\n-----END OPENSSH PRIVATE KEY-----\n"
	c := transport.Command{Path: "/bin/cat", Args: []string{"x"}}
	for _, r := range []transport.Result{{Stdout: []byte(secret)}, {Stderr: []byte(secret), ExitCode: 1}} {
		f := &transporttest.Fake{Responses: map[string]transport.Result{c.String(): r}}
		for name, run := range map[string]func() (transport.Result, error){
			"Try": func() (transport.Result, error) { return Try(context.Background(), f, c) },
			"Run": func() (transport.Result, error) { return Run(context.Background(), f, c) },
			"Find": func() (transport.Result, error) {
				_, res, err := Find(context.Background(), f, []string{"/bin/cat"}, "x")
				return res, err
			},
		} {
			res, err := run()
			if !errors.Is(err, ErrSecretInOutput) {
				t.Fatalf("%s error = %v, want ErrSecretInOutput", name, err)
			}
			if len(res.Stdout)+len(res.Stderr) != 0 || strings.Contains(err.Error(), "c2VjcmV0") {
				t.Fatalf("%s leaked output", name)
			}
		}
	}
}

func TestRunErrorOmitsOutput(t *testing.T) {
	c := transport.Command{Path: "/usr/sbin/nginx", Args: []string{"-T"}, Sudo: true}
	f := &transporttest.Fake{Responses: map[string]transport.Result{c.String(): {Stderr: []byte("password=hunter2"), ExitCode: 1}}}
	_, err := Run(context.Background(), f, c)
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("error = %v", err)
	}
}

func TestFindSkipsMissingPrograms(t *testing.T) {
	c := transport.Command{Path: "/usr/local/sbin/nginx", Args: []string{"-V"}}
	f := &transporttest.Fake{Responses: map[string]transport.Result{c.String(): {Stderr: []byte("nginx version: nginx/1.26.3")}}}
	p, _, err := Find(context.Background(), f, []string{"/usr/sbin/nginx", "/usr/local/sbin/nginx"}, "-V")
	if err != nil || p != "/usr/local/sbin/nginx" {
		t.Fatalf("Find = %q, %v", p, err)
	}
	if _, _, err := Find(context.Background(), &transporttest.Fake{}, []string{"/x"}, "-V"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("error = %v, want ErrNotFound", err)
	}
}
