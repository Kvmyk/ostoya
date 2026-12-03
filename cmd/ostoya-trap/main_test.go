package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "help command", args: []string{"help"}, wantCode: 0, wantStdout: "Usage:"},
		{name: "help short flag", args: []string{"-h"}, wantCode: 0, wantStdout: "Usage:"},
		{name: "help long flag", args: []string{"--help"}, wantCode: 0, wantStdout: "Usage:"},
		{name: "version command", args: []string{"version"}, wantCode: 0, wantStdout: "ostoya-trap " + version},
		{name: "version flag", args: []string{"--version"}, wantCode: 0, wantStdout: "ostoya-trap " + version},
		{name: "no arguments", args: nil, wantCode: 2, wantStderr: "Usage:"},
		{name: "unknown command", args: []string{"apply"}, wantCode: 2, wantStderr: "Usage:"},
		{name: "extra argument", args: []string{"version", "extra"}, wantCode: 2, wantStderr: "Usage:"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(tt.args, &stdout, &stderr); code != tt.wantCode {
				t.Errorf("run(%q) = %d, want %d", tt.args, code, tt.wantCode)
			}
			checkOutput(t, "stdout", stdout.String(), tt.wantStdout)
			checkOutput(t, "stderr", stderr.String(), tt.wantStderr)
		})
	}
}

// checkOutput requires got to contain want, or to be empty when want is empty.
func checkOutput(t *testing.T, stream, got, want string) {
	t.Helper()
	if want == "" && got != "" {
		t.Errorf("%s = %q, want empty", stream, got)
	}
	if !strings.Contains(got, want) {
		t.Errorf("%s = %q, want it to contain %q", stream, got, want)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestRunReportsWriteFailure(t *testing.T) {
	if code := run([]string{"version"}, failingWriter{}, failingWriter{}); code != 1 {
		t.Errorf("run with failing writer = %d, want 1", code)
	}
}
