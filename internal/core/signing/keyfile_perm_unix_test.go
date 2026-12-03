//go:build unix

package signing

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteKeyFileMode0600(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.key")
	if err := WriteKeyFile(path, mustKey(t)); err != nil {
		t.Fatalf("WriteKeyFile: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o600 {
		t.Fatalf("key file mode %o, want 600", got)
	}
}

// Decision B: a key file readable or writable by group or others is refused.
func TestLoadKeyFileRefusesWiderPermissions(t *testing.T) {
	for _, mode := range []os.FileMode{0o640, 0o604, 0o644, 0o660, 0o666, 0o700, 0o610, 0o602} {
		path := filepath.Join(t.TempDir(), "audit.key")
		if err := WriteKeyFile(path, mustKey(t)); err != nil {
			t.Fatalf("WriteKeyFile: %v", err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadKeyFile(path); !errors.Is(err, ErrKeyFilePermissions) {
			t.Fatalf("mode %o: got %v, want ErrKeyFilePermissions", mode, err)
		}
	}
	// 0400 is narrower than 0600 and accepted.
	path := filepath.Join(t.TempDir(), "audit.key")
	if err := WriteKeyFile(path, mustKey(t)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeyFile(path); err != nil {
		t.Fatalf("mode 400 refused: %v", err)
	}
}

func TestLoadKeyFileRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.key")
	if err := WriteKeyFile(target, mustKey(t)); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.key")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeyFile(link); err == nil {
		t.Fatal("symlinked key file loaded")
	}
}
