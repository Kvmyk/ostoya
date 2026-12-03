package plan

import (
	"strings"
	"testing"
)

func TestUnified(t *testing.T) {
	tests := []struct {
		name string
		a, b string
		want string
	}{
		{name: "identical", a: "x\ny\n", b: "x\ny\n", want: ""},
		{name: "both empty", a: "", b: "", want: ""},
		{
			name: "creation",
			a:    "", b: "a\nb\n",
			want: "--- old\n+++ new\n@@ -0,0 +1,2 @@\n+a\n+b\n",
		},
		{
			name: "deletion of all lines",
			a:    "a\n", b: "",
			want: "--- old\n+++ new\n@@ -1 +0,0 @@\n-a\n",
		},
		{
			name: "one line replaced with context",
			a:    "1\n2\n3\n4\n5\n", b: "1\n2\nX\n4\n5\n",
			want: "--- old\n+++ new\n@@ -1,5 +1,5 @@\n 1\n 2\n-3\n+X\n 4\n 5\n",
		},
		{
			name: "missing newline on new side",
			a:    "a\n", b: "a",
			want: "--- old\n+++ new\n@@ -1 +1 @@\n-a\n+a\n\\ No newline at end of file\n",
		},
		{
			name: "missing newline on old side",
			a:    "k\na", b: "k\nb\n",
			want: "--- old\n+++ new\n@@ -1,2 +1,2 @@\n k\n-a\n\\ No newline at end of file\n+b\n",
		},
		{
			name: "missing newline on both sides",
			a:    "a", b: "b",
			want: "--- old\n+++ new\n@@ -1 +1 @@\n-a\n\\ No newline at end of file\n+b\n\\ No newline at end of file\n",
		},
		{
			name: "separate hunks",
			a:    "a\n1\n2\n3\n4\n5\n6\n7\n8\nb\n", b: "A\n1\n2\n3\n4\n5\n6\n7\n8\nB\n",
			want: "--- old\n+++ new\n@@ -1,4 +1,4 @@\n-a\n+A\n 1\n 2\n 3\n@@ -7,4 +7,4 @@\n 6\n 7\n 8\n-b\n+B\n",
		},
		{
			name: "merged hunks when context overlaps",
			a:    "a\n1\n2\n3\n4\n5\n6\nb\n", b: "A\n1\n2\n3\n4\n5\n6\nB\n",
			want: "--- old\n+++ new\n@@ -1,8 +1,8 @@\n-a\n+A\n 1\n 2\n 3\n 4\n 5\n 6\n-b\n+B\n",
		},
		{
			name: "insertion in the middle",
			a:    "a\nc\n", b: "a\nb\nc\n",
			want: "--- old\n+++ new\n@@ -1,2 +1,3 @@\n a\n+b\n c\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Unified("old", "new", []byte(tt.a), []byte(tt.b))
			if got != tt.want {
				t.Errorf("Unified:\n got %q\nwant %q", got, tt.want)
			}
			if again := Unified("old", "new", []byte(tt.a), []byte(tt.b)); again != got {
				t.Error("output is not deterministic")
			}
		})
	}
}

func TestUnifiedLargeInputFallsBackToFullReplacement(t *testing.T) {
	a := strings.Repeat("a\n", 3000)
	b := strings.Repeat("b\n", 3000)
	got := Unified("old", "new", []byte(a), []byte(b))
	if !strings.HasPrefix(got, "--- old\n+++ new\n@@ -1,3000 +1,3000 @@\n-a\n") || strings.Count(got, "+b\n") != 3000 {
		t.Fatalf("unexpected large diff prefix %q", got[:min(len(got), 80)])
	}
}

func TestChangeUnifiedDiff(t *testing.T) {
	c := Change{Path: "/etc/ssh/sshd_config.d/50-ostoya.conf", After: []byte("KexAlgorithms a\n")}
	if got, want := c.UnifiedDiff(), "--- /dev/null\n+++ /etc/ssh/sshd_config.d/50-ostoya.conf\n@@ -0,0 +1 @@\n+KexAlgorithms a\n"; got != want {
		t.Errorf("creation:\n got %q\nwant %q", got, want)
	}
	c.Exists, c.Before = true, []byte("KexAlgorithms b\n")
	if got, want := c.UnifiedDiff(), "--- /etc/ssh/sshd_config.d/50-ostoya.conf\n+++ /etc/ssh/sshd_config.d/50-ostoya.conf\n@@ -1 +1 @@\n-KexAlgorithms b\n+KexAlgorithms a\n"; got != want {
		t.Errorf("replacement:\n got %q\nwant %q", got, want)
	}
	c.Before = c.After
	if got := c.UnifiedDiff(); got != "" {
		t.Errorf("identical content: %q", got)
	}
	if got := (Change{PendingActions: []PendingAction{{Kind: ActionWireGuardPSK}}}).UnifiedDiff(); got != "" {
		t.Errorf("change without file: %q", got)
	}
}
