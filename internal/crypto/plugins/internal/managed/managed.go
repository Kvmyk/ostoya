// Package managed renders, parses and safely reads the configuration file
// that Ostoya manages for a service (SPEC section 9, step 2: a separate file,
// never the user's own files).
//
// A managed file is a fixed template: constant comment lines and directive
// lines that each hold one list of names from a fixed vocabulary. Anything
// else is foreign content. Foreign content is detected on the host and is
// never read off it, logged or reported.
package managed

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/hostcmd"
)

// MaxSize bounds the managed file. Rendered files are far smaller.
const MaxSize = 16 << 10

// placeholder marks the list in a directive line of a template.
const placeholder = "%s"

var (
	statPaths = []string{"/usr/bin/stat", "/bin/stat"}
	grepPaths = []string{"/usr/bin/grep", "/bin/grep"}
	headPaths = []string{"/usr/bin/head", "/bin/head"}
)

// List is the list held by one directive line.
type List struct {
	Separator  string
	Vocabulary []string
}

// File is a managed file: a fixed absolute path and a template whose
// directive lines contain one placeholder each, filled in order from Lists.
type File struct {
	Path     string
	Template string
	Lists    []List
}

// Check validates the definition. Plugins call it from tests.
func (f File) Check() error {
	if !path.IsAbs(f.Path) || path.Clean(f.Path) != f.Path || strings.ContainsAny(f.Path, "|\n\\") {
		return fmt.Errorf("managed: invalid path %q", f.Path)
	}
	if !strings.HasSuffix(f.Template, "\n") || strings.Contains(f.Template, "\r") {
		return errors.New("managed: template must be LF-terminated lines")
	}
	lists := 0
	for _, l := range f.lines() {
		n := strings.Count(l, placeholder)
		if n > 1 || strings.Count(l, "%") != n {
			return fmt.Errorf("managed: template line %q must hold at most one placeholder", l)
		}
		lists += n
	}
	if lists != len(f.Lists) || lists == 0 {
		return errors.New("managed: template placeholders do not match the lists")
	}
	for _, l := range f.Lists {
		if l.Separator == "" || len(l.Vocabulary) == 0 {
			return errors.New("managed: list needs a separator and a vocabulary")
		}
		for _, v := range l.Vocabulary {
			if !hostcmd.ValidName(v) || strings.Contains(v, l.Separator) {
				return fmt.Errorf("managed: invalid vocabulary name %q", v)
			}
		}
	}
	return nil
}

func (f File) lines() []string {
	return strings.Split(strings.TrimSuffix(f.Template, "\n"), "\n")
}

// Render fills the template. Every list must be non-empty, without
// duplicates and taken from its vocabulary.
func (f File) Render(values ...[]string) ([]byte, error) {
	if err := f.Check(); err != nil {
		return nil, err
	}
	if len(values) != len(f.Lists) {
		return nil, errors.New("managed: wrong number of lists")
	}
	var out bytes.Buffer
	k := 0
	for _, l := range f.lines() {
		if prefix, suffix, ok := strings.Cut(l, placeholder); ok {
			if err := f.Lists[k].valid(values[k]); err != nil {
				return nil, err
			}
			out.WriteString(prefix + strings.Join(values[k], f.Lists[k].Separator) + suffix)
			k++
		} else {
			out.WriteString(l)
		}
		out.WriteByte('\n')
	}
	if out.Len() > MaxSize {
		return nil, errors.New("managed: rendered file too large")
	}
	return out.Bytes(), nil
}

func (l List) valid(names []string) error {
	if len(names) == 0 {
		return errors.New("managed: empty list")
	}
	for i, n := range names {
		if !slices.Contains(l.Vocabulary, n) || slices.Contains(names[:i], n) {
			return fmt.Errorf("managed: name %q not allowed in list", n)
		}
	}
	return nil
}

// Parse reports whether content is exactly a rendering of the template and
// returns its lists. Empty content is valid and has no lists.
func (f File) Parse(content []byte) ([][]string, bool) {
	if len(content) == 0 {
		return nil, true
	}
	if len(content) > MaxSize || !bytes.HasSuffix(content, []byte("\n")) {
		return nil, false
	}
	got := strings.Split(strings.TrimSuffix(string(content), "\n"), "\n")
	want := f.lines()
	if len(got) != len(want) {
		return nil, false
	}
	var values [][]string
	for i, l := range want {
		prefix, suffix, ok := strings.Cut(l, placeholder)
		if !ok {
			if got[i] != l {
				return nil, false
			}
			continue
		}
		middle, ok := strings.CutPrefix(got[i], prefix)
		if !ok {
			return nil, false
		}
		if middle, ok = strings.CutSuffix(middle, suffix); !ok {
			return nil, false
		}
		values = append(values, strings.Split(middle, f.Lists[len(values)].Separator))
	}
	rendered, err := f.Render(values...)
	if err != nil || !bytes.Equal(rendered, content) {
		return nil, false
	}
	return values, true
}

// patterns returns one POSIX extended regular expression per template line.
// A line of the file that matches none of them is foreign. The patterns are
// built only from the template and the vocabulary, never from host data.
func (f File) patterns() []string {
	var out []string
	k := 0
	for _, l := range f.lines() {
		prefix, suffix, ok := strings.Cut(l, placeholder)
		if !ok {
			out = append(out, quoteERE(l))
			continue
		}
		list := f.Lists[k]
		k++
		alts := make([]string, len(list.Vocabulary))
		for i, v := range list.Vocabulary {
			alts[i] = quoteERE(v)
		}
		name := "(" + strings.Join(alts, "|") + ")"
		out = append(out, quoteERE(prefix)+name+"("+quoteERE(list.Separator)+name+")*"+quoteERE(suffix))
	}
	return out
}

// quoteERE escapes the characters that POSIX defines as special in an
// extended regular expression; a backslash before them is defined to match
// the character itself.
func quoteERE(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(`^.[$()|*+?{\`, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Inspect finds and reads the managed file with fixed argument vectors and no
// shell. It checks, without following symbolic links, that the file and each
// parent directory are owned by root and not writable by group or others,
// and that the file is regular and at most MaxSize bytes. grep then counts the
// lines that do not belong to the template on the host, so foreign content is
// never transferred. Only a file without foreign lines is read.
//
// A transport failure is returned as an error. Every other outcome is a
// status in the result.
func (f File) Inspect(ctx context.Context, e transport.Executor) (inventory.ManagedFile, error) {
	mf := inventory.ManagedFile{Path: f.Path, Status: inventory.ManagedUnavailable}
	if err := f.Check(); err != nil {
		return mf, err
	}
	chain := ancestors(f.Path)
	_, res, err := hostcmd.Find(ctx, e, statPaths, append([]string{"-c", "%n|%F|%u|%a|%s", "--"}, chain...)...)
	if errors.Is(err, hostcmd.ErrNotFound) {
		return mf, nil
	}
	if err != nil {
		return mf, fmt.Errorf("managed file %s: %w", f.Path, err)
	}
	mf.Status = statStatus(res.Stdout, chain)
	if mf.Status != inventory.ManagedPresent {
		return mf, nil
	}

	args := []string{"-c", "-v", "-x", "-E"}
	for _, p := range f.patterns() {
		args = append(args, "-e", p)
	}
	_, res, err = hostcmd.Find(ctx, e, grepPaths, append(args, "--", f.Path)...)
	if errors.Is(err, hostcmd.ErrNotFound) {
		return unavailable(f.Path), nil
	}
	if err != nil {
		return unavailable(f.Path), fmt.Errorf("managed file %s: %w", f.Path, err)
	}
	// grep -c -v prints the number of foreign lines and exits 1 when there
	// are none, 0 when there are some and 2 on errors.
	count := strings.TrimSpace(string(res.Stdout))
	switch {
	case res.ExitCode == 0:
		return inventory.ManagedFile{Path: f.Path, Status: inventory.ManagedForeign}, nil
	case res.ExitCode != 1 || count != "0":
		return unavailable(f.Path), nil
	}

	_, res, err = hostcmd.Find(ctx, e, headPaths, "-c", strconv.Itoa(MaxSize+1), "--", f.Path)
	if errors.Is(err, hostcmd.ErrNotFound) {
		return unavailable(f.Path), nil
	}
	if err != nil {
		return unavailable(f.Path), fmt.Errorf("managed file %s: %w", f.Path, err)
	}
	switch {
	case res.ExitCode != 0:
		return unavailable(f.Path), nil
	case len(res.Stdout) > MaxSize:
		return inventory.ManagedFile{Path: f.Path, Status: inventory.ManagedUnsafe}, nil
	}
	if _, ok := f.Parse(res.Stdout); !ok {
		return inventory.ManagedFile{Path: f.Path, Status: inventory.ManagedForeign}, nil
	}
	return inventory.ManagedFile{Path: f.Path, Status: inventory.ManagedPresent, Content: bytes.Clone(res.Stdout)}, nil
}

func unavailable(p string) inventory.ManagedFile {
	return inventory.ManagedFile{Path: p, Status: inventory.ManagedUnavailable}
}

// ancestors returns "/", each parent directory and p itself.
func ancestors(p string) []string {
	out := []string{"/"}
	cur := ""
	for _, part := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		cur += "/" + part
		out = append(out, cur)
	}
	return out
}

type statEntry struct {
	kind string
	uid  string
	mode uint64
	size uint64
}

// statStatus judges the stat output for chain (parents first, file last).
// stat skips paths it cannot report. A skipped path counts as absent only if
// every directory above it is searchable by others; otherwise it may exist
// but be hidden from the inspection user, so the result is unavailable.
func statStatus(out []byte, chain []string) inventory.ManagedStatus {
	entries := map[string]statEntry{}
	for _, l := range hostcmd.Lines(out) {
		f := strings.Split(l, "|")
		if len(f) != 5 || !slices.Contains(chain, f[0]) {
			return inventory.ManagedUnavailable
		}
		mode, errM := strconv.ParseUint(f[3], 8, 32)
		size, errS := strconv.ParseUint(f[4], 10, 64)
		if errM != nil || errS != nil {
			return inventory.ManagedUnavailable
		}
		entries[f[0]] = statEntry{kind: f[1], uid: f[2], mode: mode, size: size}
	}
	for i, p := range chain {
		e, ok := entries[p]
		if !ok {
			return inventory.ManagedAbsent
		}
		if e.uid != "0" || e.mode&0o022 != 0 {
			return inventory.ManagedUnsafe
		}
		last := i == len(chain)-1
		switch {
		case !last && e.kind != "directory":
			return inventory.ManagedUnsafe
		case !last && e.mode&0o001 == 0:
			return inventory.ManagedUnavailable
		case last && e.kind != "regular file" && e.kind != "regular empty file":
			return inventory.ManagedUnsafe
		case last && e.size > MaxSize:
			return inventory.ManagedUnsafe
		}
	}
	return inventory.ManagedPresent
}
