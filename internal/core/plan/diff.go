package plan

import (
	"bytes"
	"fmt"
	"strings"
)

// contextLines is the number of unchanged lines around each hunk, as in
// "diff -u".
const contextLines = 3

// maxLCSCells bounds the line comparison table. Larger inputs are rendered as
// a single hunk that replaces every line, which is still a valid diff.
const maxLCSCells = 1 << 22

// Unified returns a unified diff from a (labelled from) to b (labelled to).
// It is empty when a and b are equal. Lines are compared including their
// newline, so a missing final newline is a change and is marked with
// "\ No newline at end of file". The output depends only on the inputs.
func Unified(from, to string, a, b []byte) string {
	if bytes.Equal(a, b) {
		return ""
	}
	x, y := splitLines(a), splitLines(b)
	ops := diffLines(x, y)
	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ %s\n", from, to)
	for _, h := range hunks(ops) {
		writeHunk(&out, ops[h[0]:h[1]], x, y)
	}
	return out.String()
}

// splitLines splits b after each newline. The last line has no newline if b
// does not end with one.
func splitLines(b []byte) []string {
	var lines []string
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			lines = append(lines, string(b))
			break
		}
		lines = append(lines, string(b[:i+1]))
		b = b[i+1:]
	}
	return lines
}

// op is one step of the edit script: a line kept, deleted from a or inserted
// from b. i and j are the positions in a and b before the step.
type op struct {
	kind byte // ' ', '-' or '+'
	i, j int
}

// diffLines returns an edit script with a longest common subsequence of
// lines. Ties prefer deletions before insertions, which keeps the output
// stable.
func diffLines(a, b []string) []op {
	n, m := len(a), len(b)
	if (n+1)*(m+1) > maxLCSCells {
		return replaceAll(n, m)
	}
	// lcs[i][j] is the LCS length of a[i:] and b[j:].
	lcs := make([][]int32, n+1)
	for i := range lcs {
		lcs[i] = make([]int32, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	ops := make([]op, 0, n+m)
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && a[i] == b[j]:
			ops = append(ops, op{' ', i, j})
			i++
			j++
		case i < n && (j == m || lcs[i+1][j] >= lcs[i][j+1]):
			ops = append(ops, op{'-', i, j})
			i++
		default:
			ops = append(ops, op{'+', i, j})
			j++
		}
	}
	return ops
}

func replaceAll(n, m int) []op {
	ops := make([]op, 0, n+m)
	for i := range n {
		ops = append(ops, op{'-', i, 0})
	}
	for j := range m {
		ops = append(ops, op{'+', n, j})
	}
	return ops
}

// hunks groups changed operations with up to contextLines of kept lines on
// each side. Groups separated by at most 2*contextLines kept lines are merged,
// as in GNU diff. Each hunk is a half-open range of ops.
func hunks(ops []op) [][2]int {
	var out [][2]int
	for k, o := range ops {
		if o.kind == ' ' {
			continue
		}
		start, end := max(k-contextLines, 0), min(k+1+contextLines, len(ops))
		if n := len(out); n > 0 && start <= out[n-1][1] {
			out[n-1][1] = end
			continue
		}
		out = append(out, [2]int{start, end})
	}
	return out
}

func writeHunk(out *strings.Builder, ops []op, a, b []string) {
	var oldLen, newLen int
	for _, o := range ops {
		if o.kind != '+' {
			oldLen++
		}
		if o.kind != '-' {
			newLen++
		}
	}
	fmt.Fprintf(out, "@@ -%s +%s @@\n", hunkRange(ops[0].i, oldLen), hunkRange(ops[0].j, newLen))
	for _, o := range ops {
		line := ""
		switch o.kind {
		case '+':
			line = b[o.j]
		default:
			line = a[o.i]
		}
		out.WriteByte(o.kind)
		out.WriteString(line)
		if !strings.HasSuffix(line, "\n") {
			out.WriteString("\n\\ No newline at end of file\n")
		}
	}
}

// hunkRange formats a hunk range as GNU diff does: the count is omitted when
// it is 1, and an empty range names the line before it.
func hunkRange(start, count int) string {
	switch count {
	case 0:
		return fmt.Sprintf("%d,0", start)
	case 1:
		return fmt.Sprintf("%d", start+1)
	default:
		return fmt.Sprintf("%d,%d", start+1, count)
	}
}
