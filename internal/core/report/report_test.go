package report_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/report"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/level"
)

var update = flag.Bool("update", false, "rewrite the golden files")

const fingerprint = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"

func input(t testing.TB) report.Input {
	t.Helper()
	table, err := level.Default()
	if err != nil {
		t.Fatal(err)
	}
	return report.Input{
		Version: "test",
		Time:    time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC),
		Table:   table,
		Observations: []report.Observation{
			{Source: report.SourceProbe, State: inventory.State{
				HostID: "web:443", Service: "tls", Level: 3,
				Algorithms:         []string{"tls-proto:TLSv1.2", "tls-proto:TLSv1.3", "tls-group:X25519", "cert-key:ecdsa:256", "tls-cipher:TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"},
				PublicFingerprints: []string{fingerprint},
			}},
			{Source: report.SourceInspect, State: inventory.State{
				HostID: "db", Service: "sshd", Version: "OpenSSH_10.0p1 Debian-7, OpenSSL 3.5.1",
				Algorithms:          []string{"ssh-kex:mlkem768x25519-sha256", "ssh-kex:curve25519-sha256", "ssh-hostkey:ssh-ed25519", "ssh-mac:hmac-sha1", "ssh-cipher:future@example.com"},
				SupportedAlgorithms: []string{"ssh-kex:diffie-hellman-group1-sha1"},
				PublicFingerprints:  []string{fingerprint},
			}},
			{Source: report.SourceInspect, State: inventory.State{
				HostID: "old", Service: "sshd",
				Algorithms: []string{"ssh-kex:diffie-hellman-group14-sha256", "ssh-kex:mystery"},
			}},
			{Source: report.SourceInspect, State: inventory.State{HostID: "wg", Service: "wireguard", Algorithms: []string{"wg-psk:present"}}},
			{Source: report.SourceInspect, State: inventory.State{HostID: "empty", Service: "nginx"}},
		},
		Errors: []report.ScanError{{Target: "gone:22", Message: "dial tcp: connection refused"}},
	}
}

type writer func(*report.Report, io.Writer) error

var writers = map[string]writer{
	"json":  (*report.Report).WriteJSON,
	"cbom":  (*report.Report).WriteCBOM,
	"sarif": (*report.Report).WriteSARIF,
}

func render(t testing.TB, in report.Input, format string) []byte {
	t.Helper()
	r, err := report.New(in)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := writers[format](r, &b); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

var serial = regexp.MustCompile(`urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}`)

func TestGolden(t *testing.T) {
	for format := range writers {
		t.Run(format, func(t *testing.T) {
			got := serial.ReplaceAll(render(t, input(t), format), []byte("urn:uuid:SERIAL"))
			path := "testdata/golden/" + format + ".json"
			if *update {
				if err := os.WriteFile(path, got, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path) // #nosec G304 -- fixed test path
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("output differs from %s:\n%s", path, got)
			}
		})
	}
}

func TestOutputDoesNotDependOnInputOrder(t *testing.T) {
	reversed := input(t)
	o := reversed.Observations
	for i, j := 0, len(o)-1; i < j; i, j = i+1, j-1 {
		o[i], o[j] = o[j], o[i]
	}
	for format := range writers {
		a := serial.ReplaceAll(render(t, input(t), format), nil)
		b := serial.ReplaceAll(render(t, reversed, format), nil)
		if !bytes.Equal(a, b) {
			t.Errorf("%s depends on observation order", format)
		}
	}
}

func TestJSONLevels(t *testing.T) {
	var doc struct {
		Assets []struct {
			HostID          string
			Level           int
			WeakestAccepted int
			Assessed        bool
		}
		Errors []report.ScanError
	}
	if err := json.Unmarshal(render(t, input(t), "json"), &doc); err != nil {
		t.Fatal(err)
	}
	want := map[string][3]any{"web:443": {1, 1, true}, "db": {2, 1, true}, "old": {0, 0, true}, "wg": {2, 2, true}, "empty": {0, 0, false}}
	for _, a := range doc.Assets {
		if got := [3]any{a.Level, a.WeakestAccepted, a.Assessed}; got != want[a.HostID] {
			t.Errorf("%s = %v, want %v", a.HostID, got, want[a.HostID])
		}
	}
	if len(doc.Assets) != len(want) {
		t.Errorf("assets = %d", len(doc.Assets))
	}
	// The unreachable target and the service that could not be assessed.
	if len(doc.Errors) != 2 {
		t.Errorf("errors = %+v", doc.Errors)
	}
}

func TestSARIFFindings(t *testing.T) {
	var doc struct {
		Runs []struct {
			Results []struct {
				RuleID     string
				Level      string
				Properties map[string]string
			}
		}
	}
	if err := json.Unmarshal(render(t, input(t), "sarif"), &doc); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, r := range doc.Runs[0].Results {
		got[strings.Join([]string{r.RuleID, r.Level, r.Properties["host"], r.Properties["algorithm"]}, " ")] = true
	}
	for _, want := range []string{
		"ostoya/forbidden-algorithm error old ssh-kex:diffie-hellman-group14-sha256",
		"ostoya/unknown-algorithm error old ssh-kex:mystery",
		"ostoya/forbidden-algorithm warning db ssh-mac:hmac-sha1",
		"ostoya/unknown-algorithm warning db ssh-cipher:future@example.com",
		"ostoya/forbidden-algorithm warning web:443 tls-cipher:TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
		"ostoya/below-target warning web:443 ",
		"ostoya/below-target warning old ",
		"ostoya/scan-error error gone:22 ",
		"ostoya/scan-error error empty/nginx ",
	} {
		if !got[want] {
			t.Errorf("missing result %q in %v", want, got)
		}
	}
	if got["ostoya/below-target warning db "] || got["ostoya/below-target warning empty "] {
		t.Error("unexpected below-target result")
	}
}

func TestEmptyReport(t *testing.T) {
	in := input(t)
	in.Observations, in.Errors = nil, nil
	for format := range writers {
		validate(t, format, render(t, in, format))
	}
}

func TestSerialNumbersAreRandom(t *testing.T) {
	a, b := serial.Find(render(t, input(t), "cbom")), serial.Find(render(t, input(t), "cbom"))
	if a == nil || bytes.Equal(a, b) {
		t.Errorf("serial numbers %s and %s", a, b)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestWriteFailure(t *testing.T) {
	r, err := report.New(input(t))
	if err != nil {
		t.Fatal(err)
	}
	for format, write := range writers {
		if write(r, failingWriter{}) == nil {
			t.Errorf("%s ignored the write failure", format)
		}
	}
}

func TestNewRejectsInvalidFields(t *testing.T) {
	cases := map[string]func(*report.Observation){
		"no host":            func(o *report.Observation) { o.State.HostID = "" },
		"host with space":    func(o *report.Observation) { o.State.HostID = "a b" },
		"no service":         func(o *report.Observation) { o.State.Service = "" },
		"bad source":         func(o *report.Observation) { o.Source = "guess" },
		"control in version": func(o *report.Observation) { o.State.Version = "a\x1b[2J" },
		"long version":       func(o *report.Observation) { o.State.Version = strings.Repeat("v ", 400) },
		"space in algorithm": func(o *report.Observation) { o.State.Algorithms = []string{"ssh-kex:a b"} },
		"long algorithm":     func(o *report.Observation) { o.State.SupportedAlgorithms = []string{strings.Repeat("a.", 100)} },
		"psk value":          func(o *report.Observation) { o.State.Algorithms = []string{"wg-psk:hunter2"} },
		"fingerprint format": func(o *report.Observation) { o.State.PublicFingerprints = []string{"aa:bb"} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			in := input(t)
			mutate(&in.Observations[0])
			if _, err := report.New(in); err == nil {
				t.Error("accepted")
			}
		})
	}
}
