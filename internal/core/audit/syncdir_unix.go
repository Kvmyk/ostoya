//go:build unix

package audit

import (
	"os"
	"path/filepath"
)

// syncDir flushes a directory so that a rename inside it survives a crash.
func syncDir(dir string) error {
	d, err := os.Open(filepath.Clean(dir))
	if err != nil {
		return err
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return err
	}
	return d.Close()
}
