package managed

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/core/transport/transporttest"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
)

const foreignMarker = "OSTOYA-TEST-FOREIGN-LINE-MARKER"

var testFile = File{
	Path:     "/etc/svc/ostoya/50-ostoya.conf",
	Template: "# Managed by Ostoya. Source: https://example.org/a(b)?c=[d]\nKex %s\nGroups %s;\n",
	Lists: []List{
		{Separator: ",", Vocabulary: []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"}},
		{Separator: ":", Vocabulary: []string{"X25519MLKEM768", "X25519"}},
	},
}

const goodContent = "# Managed by Ostoya. Source: https://example.org/a(b)?c=[d]\nKex mlkem768x25519-sha256,curve25519-sha256\nGroups X25519;\n"

func TestRenderAndParse(t *testing.T) {
	if err := testFile.Check(); err != nil {
		t.Fatal(err)
	}
	got, err := testFile.Render([]string{"mlkem768x25519-sha256", "curve25519-sha256"}, []string{"X25519"})
	if err != nil || string(got) != goodContent {
		t.Fatalf("Render = %q, %v", got, err)
	}
	values, ok := testFile.Parse(got)
	if !ok || !slices.Equal(values[0], []string{"mlkem768x25519-sha256", "curve25519-sha256"}) || !slices.Equal(values[1], []string{"X25519"}) {
		t.Fatalf("Parse = %q, %v", values, ok)
	}
	if _, ok := testFile.Parse(nil); !ok {
		t.Error("empty content should parse")
	}
	for _, bad := range [][][]string{
		{{"diffie-hellman-group14-sha256"}, {"X25519"}},
		{{"curve25519-sha256", "curve25519-sha256"}, {"X25519"}},
		{{}, {"X25519"}},
		{{"curve25519-sha256"}},
	} {
		if _, err := testFile.Render(bad...); err == nil {
			t.Errorf("Render(%q) accepted", bad)
		}
	}
}

func TestParseRejectsForeignContent(t *testing.T) {
	for _, c := range []string{
		goodContent + "PermitRootLogin yes\n",
		strings.TrimSuffix(goodContent, "\n"),
		strings.Replace(goodContent, "# Managed", "#Managed", 1),
		strings.Replace(goodContent, "curve25519-sha256", "diffie-hellman-group1-sha1", 1),
		strings.Replace(goodContent, "curve25519-sha256", "mlkem768x25519-sha256", 1),
		strings.Replace(goodContent, ",", ", ", 1),
		strings.Replace(goodContent, "Groups X25519;", "Groups X25519; "+foreignMarker, 1),
		strings.Replace(goodContent, "\n", "\r\n", 1),
		"",
	} {
		if c == "" {
			continue
		}
		if _, ok := testFile.Parse([]byte(c)); ok {
			t.Errorf("Parse accepted %q", c)
		}
	}
}

func TestCheckRejectsBadDefinitions(t *testing.T) {
	for _, f := range []File{
		{Path: "relative", Template: "A %s\n", Lists: []List{{",", []string{"a"}}}},
		{Path: "/a/../b", Template: "A %s\n", Lists: []List{{",", []string{"a"}}}},
		{Path: "/a", Template: "A %s", Lists: []List{{",", []string{"a"}}}},
		{Path: "/a", Template: "A %s %s\n", Lists: []List{{",", []string{"a"}}, {",", []string{"a"}}}},
		{Path: "/a", Template: "A %d\n", Lists: nil},
		{Path: "/a", Template: "A %s\n", Lists: []List{{",", []string{"a,b"}}}},
		{Path: "/a", Template: "A %s\n", Lists: []List{{",", []string{"a b"}}}},
	} {
		if err := f.Check(); err == nil {
			t.Errorf("Check(%+v) accepted", f)
		}
	}
}

func TestPatternsMatchOnlyTemplateLines(t *testing.T) {
	pats := testFile.patterns()
	matches := func(line string) bool {
		for _, p := range pats {
			if regexp.MustCompile("^(" + p + ")$").MatchString(line) {
				return true
			}
		}
		return false
	}
	for _, l := range strings.Split(strings.TrimSuffix(goodContent, "\n"), "\n") {
		if !matches(l) {
			t.Errorf("template line %q not matched", l)
		}
	}
	for _, l := range []string{"PermitRootLogin yes", "Kex " + foreignMarker, "Kex curve25519-sha256,", "Groups X25519", "# Managed by Ostoya. Source: https://example.orgXa(b)?c=[d]", "-----BEGIN OPENSSH PRIVATE KEY-----"} {
		if matches(l) {
			t.Errorf("foreign line %q matched", l)
		}
	}
}

// TestPatternsWithRealGrep runs the host-side check with the grep found on
// the test machine, using the exact argument vector Inspect sends.
func TestPatternsWithRealGrep(t *testing.T) {
	grep, err := exec.LookPath("grep")
	if err != nil || runtime.GOOS == "windows" {
		t.Skip("grep not available")
	}
	dir := t.TempDir()
	run := func(content string) (string, int) {
		p := filepath.Join(dir, "f")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		args := []string{"-c", "-v", "-x", "-E"}
		for _, pat := range testFile.patterns() {
			args = append(args, "-e", pat)
		}
		cmd := exec.CommandContext(t.Context(), grep, append(args, "--", p)...) // #nosec G204 -- test runs a fixed program on a temporary file.
		out, err := cmd.Output()
		code := 0
		var ee *exec.ExitError
		switch {
		case errors.As(err, &ee):
			code = ee.ExitCode()
			if len(ee.Stderr) > 0 {
				t.Errorf("grep warned: %s", ee.Stderr)
			}
		case err != nil:
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out)), code
	}
	if out, code := run(goodContent); out != "0" || code != 1 {
		t.Errorf("own content: %q exit %d", out, code)
	}
	if out, code := run(goodContent + foreignMarker + "\n"); out != "1" || code != 0 {
		t.Errorf("foreign content: %q exit %d", out, code)
	}
}

func statCmd(path string) transport.Command {
	return transport.Command{Path: "/usr/bin/stat", Args: append([]string{"-c", "%n|%F|%u|%a|%s", "--"}, ancestors(path)...)}
}

func grepCmd() transport.Command {
	args := []string{"-c", "-v", "-x", "-E"}
	for _, p := range testFile.patterns() {
		args = append(args, "-e", p)
	}
	return transport.Command{Path: "/usr/bin/grep", Args: append(args, "--", testFile.Path)}
}

var headCmd = transport.Command{Path: "/usr/bin/head", Args: []string{"-c", "16385", "--", testFile.Path}}

func statLines(lines ...string) transport.Result {
	return transport.Result{Stdout: []byte(strings.Join(lines, "\n") + "\n")}
}

var safeDirs = []string{"/|directory|0|755|4096", "/etc|directory|0|755|4096", "/etc/svc|directory|0|755|4096", "/etc/svc/ostoya|directory|0|755|4096"}

func inspectWith(t *testing.T, responses map[string]transport.Result) inventory.ManagedFile {
	t.Helper()
	f := &transporttest.Fake{Responses: responses}
	mf, err := testFile.Inspect(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if mf.Path != testFile.Path {
		t.Errorf("Path = %q", mf.Path)
	}
	if strings.Contains(string(mf.Content), foreignMarker) {
		t.Fatal("foreign content stored")
	}
	for _, c := range f.Calls() {
		if c.Sudo || c.Path == "/bin/sh" || slices.Contains(c.Args, "sh") {
			t.Errorf("unexpected command %s", c)
		}
	}
	return mf
}

func TestInspect(t *testing.T) {
	file := func(kind, uid, mode, size string) string {
		return testFile.Path + "|" + kind + "|" + uid + "|" + mode + "|" + size
	}
	good := file("regular file", "0", "644", "120")
	tests := []struct {
		name      string
		responses map[string]transport.Result
		want      inventory.ManagedStatus
		content   string
	}{
		{"present", map[string]transport.Result{
			statCmd(testFile.Path).String(): statLines(append(slices.Clone(safeDirs), good)...),
			grepCmd().String():              {Stdout: []byte("0\n"), ExitCode: 1},
			headCmd.String():                transporttest.Stdout(goodContent),
		}, inventory.ManagedPresent, goodContent},
		{"absent file", map[string]transport.Result{
			statCmd(testFile.Path).String(): {Stdout: statLines(safeDirs...).Stdout, ExitCode: 1},
		}, inventory.ManagedAbsent, ""},
		{"absent directory", map[string]transport.Result{
			statCmd(testFile.Path).String(): {Stdout: statLines(safeDirs[:3]...).Stdout, ExitCode: 1},
		}, inventory.ManagedAbsent, ""},
		{"parent not searchable", map[string]transport.Result{
			statCmd(testFile.Path).String(): {Stdout: statLines(safeDirs[0], safeDirs[1], "/etc/svc|directory|0|750|4096").Stdout, ExitCode: 1},
		}, inventory.ManagedUnavailable, ""},
		{"symlinked file", map[string]transport.Result{
			statCmd(testFile.Path).String(): statLines(append(slices.Clone(safeDirs), file("symbolic link", "0", "777", "9"))...),
		}, inventory.ManagedUnsafe, ""},
		{"symlinked parent", map[string]transport.Result{
			statCmd(testFile.Path).String(): statLines(safeDirs[0], safeDirs[1], "/etc/svc|symbolic link|0|777|4", safeDirs[3], good),
		}, inventory.ManagedUnsafe, ""},
		{"world-writable parent", map[string]transport.Result{
			statCmd(testFile.Path).String(): statLines(safeDirs[0], safeDirs[1], safeDirs[2], "/etc/svc/ostoya|directory|0|1777|4096", good),
		}, inventory.ManagedUnsafe, ""},
		{"file owned by user", map[string]transport.Result{
			statCmd(testFile.Path).String(): statLines(append(slices.Clone(safeDirs), file("regular file", "1000", "644", "120"))...),
		}, inventory.ManagedUnsafe, ""},
		{"group-writable file", map[string]transport.Result{
			statCmd(testFile.Path).String(): statLines(append(slices.Clone(safeDirs), file("regular file", "0", "664", "120"))...),
		}, inventory.ManagedUnsafe, ""},
		{"fifo", map[string]transport.Result{
			statCmd(testFile.Path).String(): statLines(append(slices.Clone(safeDirs), file("fifo", "0", "644", "0"))...),
		}, inventory.ManagedUnsafe, ""},
		{"too large", map[string]transport.Result{
			statCmd(testFile.Path).String(): statLines(append(slices.Clone(safeDirs), file("regular file", "0", "644", "16385"))...),
		}, inventory.ManagedUnsafe, ""},
		{"foreign lines", map[string]transport.Result{
			statCmd(testFile.Path).String(): statLines(append(slices.Clone(safeDirs), good)...),
			grepCmd().String():              {Stdout: []byte("1\n"), ExitCode: 0},
			headCmd.String():                transporttest.Stdout(goodContent + foreignMarker + "\n"),
		}, inventory.ManagedForeign, ""},
		{"lines in wrong order", map[string]transport.Result{
			statCmd(testFile.Path).String(): statLines(append(slices.Clone(safeDirs), good)...),
			grepCmd().String():              {Stdout: []byte("0\n"), ExitCode: 1},
			headCmd.String():                transporttest.Stdout("Groups X25519;\n" + goodContent),
		}, inventory.ManagedForeign, ""},
		{"unreadable", map[string]transport.Result{
			statCmd(testFile.Path).String(): statLines(append(slices.Clone(safeDirs), good)...),
			grepCmd().String():              {ExitCode: 2},
		}, inventory.ManagedUnavailable, ""},
		{"no stat", map[string]transport.Result{}, inventory.ManagedUnavailable, ""},
		{"unexpected stat output", map[string]transport.Result{
			statCmd(testFile.Path).String(): statLines("/other|directory|0|755|1"),
		}, inventory.ManagedUnavailable, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mf := inspectWith(t, tt.responses)
			if mf.Status != tt.want || string(mf.Content) != tt.content {
				t.Errorf("Inspect = %q %q, want %q %q", mf.Status, mf.Content, tt.want, tt.content)
			}
		})
	}
}

func TestInspectNeverReadsFileWithForeignLines(t *testing.T) {
	f := &transporttest.Fake{Responses: map[string]transport.Result{
		statCmd(testFile.Path).String(): statLines(append(slices.Clone(safeDirs), testFile.Path+"|regular file|0|644|120")...),
		grepCmd().String():              {Stdout: []byte("2\n"), ExitCode: 0},
	}}
	if _, err := testFile.Inspect(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.Calls() {
		if strings.HasSuffix(c.Path, "/head") {
			t.Fatalf("file with foreign lines was read: %s", c)
		}
	}
}
