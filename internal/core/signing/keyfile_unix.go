//go:build unix

package signing

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// openKeyFile opens the key file without following a final symlink.
func openKeyFile(path string) (*os.File, error) {
	return os.OpenFile(filepath.Clean(path), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

// checkKeyFileOwnerAndMode refuses key files with any permission bit beyond
// 0600 (group, others, execute, setuid/setgid/sticky), and files owned by a
// different user than the current one.
func checkKeyFileOwnerAndMode(fi fs.FileInfo) error {
	if perm := fi.Mode() & (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky); perm&^0o600 != 0 {
		return fmt.Errorf("%w: mode %v, want 0600 or narrower", ErrKeyFilePermissions, perm)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: cannot read file owner", ErrKeyFilePermissions)
	}
	if uid := os.Geteuid(); int64(st.Uid) != int64(uid) {
		return fmt.Errorf("%w: owned by uid %d, not %d", ErrKeyFilePermissions, st.Uid, uid)
	}
	return nil
}
