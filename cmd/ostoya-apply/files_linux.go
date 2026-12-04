package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

var errUnsafe = errors.New("unsafe filesystem object")

// Walk from the trusted root. Once verified, a directory cannot be replaced
// by the sudo caller because both it and its parent deny unprivileged writes.
func (h helper) dirs(path string, create bool) error {
	rel, err := filepath.Rel(h.root, path)
	if err != nil || !filepath.IsLocal(rel) {
		return errUnsafe
	}
	cur := h.root
	for _, part := range strings.Split(rel, "/") {
		cur = filepath.Join(cur, part)
		if create {
			if err := os.Mkdir(cur, 0700); err != nil && !os.IsExist(err) {
				return fmt.Errorf("create directory: %w", err)
			}
		}
		st, err := os.Lstat(cur)
		if err != nil {
			return fmt.Errorf("inspect directory: %w", err)
		}
		if create && (cur == path || filepath.Base(cur) == "apply") && st.Mode().Perm() != 0700 {
			return errUnsafe
		}
		if !st.IsDir() || st.Mode().Perm()&0022 != 0 || int64(st.Sys().(*syscall.Stat_t).Uid) != int64(os.Geteuid()) {
			return errUnsafe
		}
	}
	return nil
}

type snapshot struct {
	data   []byte
	exists bool
	mode   os.FileMode
	gid    int
}

func (h helper) live(s service) (snapshot, error) {
	p := filepath.Join(h.root, s.path)
	if err := h.dirs(filepath.Dir(p), false); err != nil {
		return snapshot{}, err
	}
	f, err := openFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(err) {
		return snapshot{}, nil
	}
	if err != nil {
		return snapshot{}, fmt.Errorf("open managed file: %w", err)
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return snapshot{}, fmt.Errorf("inspect file: %w", err)
	}
	sys := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || sys.Nlink != 1 || int64(sys.Uid) != int64(os.Geteuid()) || st.Mode().Perm()&0022 != 0 || st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return snapshot{}, errUnsafe
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return snapshot{}, fmt.Errorf("read file: %w", err)
	}
	if len(b) > 0 && !s.valid(b) {
		return snapshot{}, errUnsafe
	}
	return snapshot{b, true, st.Mode().Perm(), int(sys.Gid)}, nil
}

func syncDir(p string) error {
	d, err := openFile(p, os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return fmt.Errorf("open directory: %w", err)
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

func atomicWrite(p string, b []byte, mode os.FileMode, gid int) error {
	dir := filepath.Dir(p)
	f, err := os.CreateTemp(dir, ".ostoya-")
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err = f.Write(b); err == nil && gid >= 0 {
		err = f.Chown(-1, gid)
	}
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return fmt.Errorf("prepare atomic write: %w", err)
	}
	if closeErr != nil {
		return fmt.Errorf("close temporary file: %w", closeErr)
	}
	if err = os.Rename(f.Name(), p); err != nil {
		return fmt.Errorf("publish temporary file: %w", err)
	}
	return syncDir(dir)
}

// openFile confines the final lookup to the verified parent directory.
func openFile(path string, flags int, mode os.FileMode) (*os.File, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("open parent: %w", err)
	}
	defer func() { _ = root.Close() }()
	return root.OpenFile(filepath.Base(path), flags, mode)
}

func readFile(path string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("open parent: %w", err)
	}
	defer func() { _ = root.Close() }()
	return fs.ReadFile(root.FS(), filepath.Base(path))
}
