//go:build !unix && !windows

package signing

import (
	"fmt"
	"io/fs"
	"os"
)

// openKeyFile is refused on platforms where ostoya cannot check key file
// permissions.
func openKeyFile(string) (*os.File, error) {
	return nil, fmt.Errorf("%w: key files are not supported on this platform", ErrKeyFilePermissions)
}

// checkKeyFileOwnerAndMode always refuses on unsupported platforms.
func checkKeyFileOwnerAndMode(fs.FileInfo) error {
	return fmt.Errorf("%w: cannot check key file permissions on this platform", ErrKeyFilePermissions)
}
