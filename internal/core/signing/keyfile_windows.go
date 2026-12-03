//go:build windows

package signing

import (
	"io/fs"
	"os"
	"path/filepath"
)

// openKeyFile opens the key file. Windows has no O_NOFOLLOW; symlinks to key
// files are rare there and ostoya does not target Windows hosts.
func openKeyFile(path string) (*os.File, error) {
	return os.Open(filepath.Clean(path))
}

// checkKeyFileOwnerAndMode is a no-op on Windows. Unix permission bits do not
// map to Windows ACLs, so this helper exists only so that developers on
// Windows can run the tests. The Unix build (all production targets) always
// enforces mode 0600 and ownership. Checking ACLs is future work (ADR 0002).
func checkKeyFileOwnerAndMode(fs.FileInfo) error {
	return nil
}
