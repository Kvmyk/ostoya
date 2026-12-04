package transport

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestArgvAddsSudoPrefix(t *testing.T) {
	got, err := Command{Path: "/usr/sbin/sshd", Args: []string{"-T"}, Sudo: true}.Argv()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"sudo", "-n", "--", "/usr/sbin/sshd", "-T"}
	if !slices.Equal(got, want) {
		t.Fatalf("argv = %q, want %q", got, want)
	}
}

func TestArgvRejectsUnsafeCommands(t *testing.T) {
	for _, c := range []Command{
		{},
		{Path: "a\x00b"},
		{Path: "wg", Args: []string{"show", "wg0\nprivate-key"}},
		{Path: "wg", Args: []string{"x\ry"}},
	} {
		if _, err := c.Argv(); !errors.Is(err, ErrInvalidCommand) {
			t.Errorf("Argv(%q) error = %v, want ErrInvalidCommand", c.Args, err)
		}
		if _, err := remoteCommandLine(c); !errors.Is(err, ErrInvalidCommand) {
			t.Errorf("remoteCommandLine(%q) error = %v, want ErrInvalidCommand", c.Args, err)
		}
	}
}

func requireSh(t *testing.T) string {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("POSIX shell not available")
	}
	return sh
}

// shRoundTrip parses a remote command line with a real POSIX shell and
// returns the words it produced.
func shRoundTrip(t testing.TB, sh, line string) []string {
	t.Helper()
	// #nosec G204 -- test emulates the remote login shell parsing the line.
	out, err := exec.CommandContext(t.Context(), sh, "-c", "set -- "+line+`; for a in "$@"; do printf '%s\0' "$a"; done`).Output()
	if err != nil {
		t.Fatalf("shell rejected %q: %v", line, err)
	}
	words := bytes.Split(out, []byte{0})
	res := make([]string, 0, len(words))
	for _, w := range words[:len(words)-1] {
		res = append(res, string(w))
	}
	return res
}

func TestQuoteRoundTripsThroughShell(t *testing.T) {
	sh := requireSh(t)
	c := Command{Path: "printf", Args: []string{
		"", " ", "a b", "'", `"`, `\`, "$(touch pwned)", "`id`", ";", "&&", "|", "*", "~", "$HOME", "!x", "-n", "é",
	}}
	line, err := remoteCommandLine(c)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := c.Argv()
	if got := shRoundTrip(t, sh, line); !slices.Equal(got, want) {
		t.Fatalf("shell words = %q, want %q", got, want)
	}
}

func FuzzQuote(f *testing.F) {
	for _, s := range []string{"", "'", `'\''`, "$(id)", "a b c", "\t", "*"} {
		f.Add(s)
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		f.Skip("POSIX shell not available")
	}
	f.Fuzz(func(t *testing.T, s string) {
		c := Command{Path: "x", Args: []string{s}}
		line, err := remoteCommandLine(c)
		if err != nil {
			if !errors.Is(err, ErrInvalidCommand) {
				t.Fatal(err)
			}
			return
		}
		got := shRoundTrip(t, sh, line)
		if len(got) != 2 || got[1] != s {
			t.Fatalf("round trip of %q = %q", s, got)
		}
	})
}

func TestLocalConnectorRejectsRemoteHost(t *testing.T) {
	_, err := LocalConnector{}.Open(context.Background(), Host{Address: "192.0.2.1"})
	if !errors.Is(err, ErrNotLocal) {
		t.Fatalf("Open error = %v, want ErrNotLocal", err)
	}
}

func openLocal(t *testing.T) Executor {
	t.Helper()
	requireSh(t)
	e, err := LocalConnector{}.Open(context.Background(), Host{Address: "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	return e
}

func TestLocalRunPassesArgvWithoutShell(t *testing.T) {
	e := openLocal(t)
	dir := t.TempDir()
	marker := dir + "/pwned"
	res, err := e.Run(context.Background(), Command{Path: "echo", Args: []string{"$(touch " + marker + ")", ";", "x"}})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(res.Stdout), "$(touch "+marker+") ; x\n"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("argument was interpreted by a shell")
	}
}

func TestLocalRunReportsExitCodes(t *testing.T) {
	e := openLocal(t)
	res, err := e.Run(context.Background(), Command{Path: "sh", Args: []string{"-c", "echo out; echo err >&2; exit 3"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 3 || string(res.Stdout) != "out\n" || string(res.Stderr) != "err\n" {
		t.Fatalf("result = %+v", res)
	}
	res, err = e.Run(context.Background(), Command{Path: "/nonexistent/ostoya-test"})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != ExitNotFound {
		t.Fatalf("exit code = %d, want %d", res.ExitCode, ExitNotFound)
	}
}

func TestLocalRunHonoursContext(t *testing.T) {
	e := openLocal(t)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := e.Run(ctx, Command{Path: "sleep", Args: []string{"10"}})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want deadline exceeded", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("command was not stopped at the deadline")
	}
}

func TestLocalRunCapsOutput(t *testing.T) {
	e := openLocal(t)
	_, err := e.Run(context.Background(), Command{Path: "head", Args: []string{"-c", "5000000", "/dev/zero"}})
	if !errors.Is(err, ErrOutputTooLarge) {
		t.Fatalf("error = %v, want ErrOutputTooLarge", err)
	}
}

func TestArgvCapsStdinAndStringOmitsIt(t *testing.T) {
	c := Command{Path: "/usr/bin/cat", Stdin: []byte("KexAlgorithms secret-looking-content\n")}
	if _, err := c.Argv(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(c.String(), "secret-looking-content") {
		t.Fatalf("String() = %q includes standard input", c.String())
	}
	c.Stdin = make([]byte, MaxInput)
	if _, err := c.Argv(); err != nil {
		t.Fatalf("stdin at the limit: %v", err)
	}
	c.Stdin = make([]byte, MaxInput+1)
	if _, err := c.Argv(); !errors.Is(err, ErrInvalidCommand) {
		t.Fatalf("stdin over the limit: error = %v, want ErrInvalidCommand", err)
	}
}

func TestLocalRunPassesStdin(t *testing.T) {
	e := openLocal(t)
	in := []byte("a\nb $(touch x)\n")
	res, err := e.Run(context.Background(), Command{Path: "cat", Stdin: in})
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != string(in) {
		t.Fatalf("stdout = %q, want %q", res.Stdout, in)
	}
	if _, err := e.Run(context.Background(), Command{Path: "cat", Stdin: make([]byte, MaxInput+1)}); !errors.Is(err, ErrInvalidCommand) {
		t.Fatalf("oversized stdin: error = %v, want ErrInvalidCommand", err)
	}
}
