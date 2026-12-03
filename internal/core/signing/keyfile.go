package signing

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// keyFileMagic starts every key file. The rest of the file is the 32-byte
// Ed25519 seed followed by the 32-byte ML-DSA-65 seed.
const keyFileMagic = "ostoya-hybrid-key-v1\n"

const keyFileSize = len(keyFileMagic) + 2*seedSize

// WriteKeyFile stores k's two seeds in a new file with mode 0600. It never
// overwrites an existing file.
func WriteKeyFile(path string, k *PrivateKey) (err error) {
	if !k.valid() {
		return fmt.Errorf("%w: missing private key", ErrInvalidKey)
	}
	edSeed, mlSeed := k.seeds()
	buf := make([]byte, 0, keyFileSize)
	buf = append(buf, keyFileMagic...)
	buf = append(buf, edSeed...)
	buf = append(buf, mlSeed...)
	defer func() {
		clear(edSeed)
		clear(mlSeed)
		clear(buf)
	}()

	clean := filepath.Clean(path)
	f, err := os.OpenFile(clean, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("signing: create key file: %w", err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("signing: close key file: %w", cerr)
		}
		if err != nil {
			_ = os.Remove(clean)
		}
	}()
	if _, err := f.Write(buf); err != nil {
		return fmt.Errorf("signing: write key file: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("signing: sync key file: %w", err)
	}
	return nil
}

// LoadKeyFile reads a key written by WriteKeyFile. It refuses symlinks,
// non-regular files and (on Unix) files readable or writable by group or
// others, or owned by another user.
func LoadKeyFile(path string) (*PrivateKey, error) {
	f, err := openKeyFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("signing: open key file: %w", err)
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("signing: stat key file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: key file is not a regular file", ErrInvalidKey)
	}
	if err := checkKeyFileOwnerAndMode(fi); err != nil {
		return nil, err
	}

	buf := make([]byte, keyFileSize+1)
	defer clear(buf)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("signing: read key file: %w", err)
	}
	if n != keyFileSize || !bytes.HasPrefix(buf, []byte(keyFileMagic)) {
		return nil, fmt.Errorf("%w: key file has wrong format", ErrInvalidKey)
	}
	body := buf[len(keyFileMagic):keyFileSize]
	return NewPrivateKeyFromSeeds(body[:seedSize], body[seedSize:])
}
