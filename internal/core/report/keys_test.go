package report_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Kvmyk/ostoya/internal/core/report"
)

// secretBody is a marker that must never appear in any output or error.
const secretBody = "FAKEsecretBODY0000"

// keyMaterial holds fake private keys in the shapes they could arrive in.
func keyMaterial() map[string]string {
	dashes := strings.Repeat("-", 5)
	return map[string]string{
		"pem":           dashes + "BEGIN PRIVATE KEY" + dashes + " " + secretBody,
		"openssh":       dashes + "BEGIN OPENSSH PRIVATE KEY" + dashes + secretBody,
		"openssh body":  "b3BlbnNzaC1rZXktdjE" + secretBody,
		"openssh magic": "openssh-key-v1" + secretBody,
		"lower case":    "private key=" + secretBody,
		"age":           "AGE-SECRET-KEY-1" + secretBody,
		"wireguard":     secretBody + strings.Repeat("A", 25) + "=",
		"bare base64":   secretBody + strings.Repeat("aB3", 20),
	}
}

// Invariant 2: private keys never reach a report or an error message.
func TestInvariantNoPrivateKeyInReports(t *testing.T) {
	fields := map[string]func(*report.Input, string){
		"tool version": func(in *report.Input, s string) { in.Version = s },
		"host":         func(in *report.Input, s string) { in.Observations[0].State.HostID = s },
		"service":      func(in *report.Input, s string) { in.Observations[0].State.Service = s },
		"version":      func(in *report.Input, s string) { in.Observations[0].State.Version = s },
		"algorithm":    func(in *report.Input, s string) { in.Observations[0].State.Algorithms = []string{"ssh-kex:x", s} },
		"supported":    func(in *report.Input, s string) { in.Observations[0].State.SupportedAlgorithms = []string{s} },
		"fingerprint":  func(in *report.Input, s string) { in.Observations[0].State.PublicFingerprints = []string{s} },
		"source":       func(in *report.Input, s string) { in.Observations[0].Source = report.Source(s) },
	}
	for kind, secret := range keyMaterial() {
		for field, set := range fields {
			t.Run(kind+" in "+field, func(t *testing.T) {
				in := input(t)
				set(&in, secret)
				r, err := report.New(in)
				if !errors.Is(err, report.ErrKeyMaterial) || r != nil {
					t.Fatalf("report = %v, error = %v", r != nil, err)
				}
				if strings.Contains(err.Error(), secretBody) {
					t.Error("error echoes the material")
				}
			})
		}
		t.Run(kind+" in scan error", func(t *testing.T) {
			if got := report.SanitizeMessage("remote said: " + secret); strings.Contains(got, secretBody) {
				t.Errorf("SanitizeMessage = %q", got)
			}
			in := input(t)
			in.Errors = []report.ScanError{{Target: secret, Message: "stderr:\n" + secret}}
			r, err := report.New(in)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range r.Errors() {
				if strings.Contains(e.Target+e.Message, secretBody) {
					t.Errorf("error entry leaks: %+v", e)
				}
			}
			for format := range writers {
				if bytes.Contains(render(t, in, format), []byte(secretBody)) {
					t.Errorf("%s leaks the material", format)
				}
			}
		})
	}
}

func TestSanitizeMessage(t *testing.T) {
	if got := report.SanitizeMessage("a\r\n\x1b[31mb\xff"); strings.ContainsAny(got, "\r\n\x1b") || !utf8.ValidString(got) {
		t.Errorf("not sanitised: %q", got)
	}
	if got := report.SanitizeMessage(strings.Repeat("é ", 2000)); len(got) > 520 {
		t.Errorf("length = %d", len(got))
	}
	if got := report.SanitizeMessage("dial tcp 10.0.0.1:22: connection refused"); got != "dial tcp 10.0.0.1:22: connection refused" {
		t.Errorf("changed a harmless message: %q", got)
	}
}
