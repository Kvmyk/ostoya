//go:build !unix

package audit

// syncDir is a no-op where directories cannot be opened for syncing
// (Windows). Rename durability there relies on the file system.
func syncDir(string) error { return nil }
