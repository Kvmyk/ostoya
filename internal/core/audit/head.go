package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kvmyk/ostoya/internal/core/signing"
)

// Head is the signed checkpoint of the last entry, kept in a file next to
// the log and replaced atomically after every append.
type Head struct {
	V     int    `json:"v"`
	Seq   uint64 `json:"seq"`
	Hash  string `json:"hash"`
	Time  string `json:"time"`
	KeyID string `json:"key_id"`
	Sig   *Sig   `json:"sig,omitempty"`
}

// HeadPathFor returns the default head path for a log: the log path with its
// extension replaced by ".head" (audit.jsonl -> audit.head).
func HeadPathFor(logPath string) string {
	return strings.TrimSuffix(logPath, filepath.Ext(logPath)) + ".head"
}

// sealHead signs h with purpose audit-head and returns the encoded head.
func sealHead(k *signing.PrivateKey, h Head) ([]byte, error) {
	h.Sig = nil
	payload, err := json.Marshal(h)
	if err != nil {
		return nil, fmt.Errorf("audit: encode head: %w", err)
	}
	sig, err := k.Sign(signing.PurposeAuditHead, payload)
	if err != nil {
		return nil, fmt.Errorf("audit: sign head: %w", err)
	}
	h.Sig = &Sig{Ed25519: sig.Ed25519, MLDSA65: sig.MLDSA65}
	out, err := json.Marshal(h)
	if err != nil {
		return nil, fmt.Errorf("audit: encode head: %w", err)
	}
	return out, nil
}

// ParseHead decodes a head file and verifies its signature against trusted
// keys (any one trusted key suffices). A single trailing newline is allowed.
func ParseHead(data []byte, trusted []signing.PublicKey) (*Head, error) {
	v, err := signing.NewVerifier(signing.PurposeAuditHead, 1, trusted)
	if err != nil {
		return nil, fmt.Errorf("audit: head verifier: %w", err)
	}
	data = bytes.TrimSuffix(data, []byte("\n"))
	var h Head
	if err := decodeStrict(data, &h); err != nil {
		return nil, fmt.Errorf("audit: head: %w", err)
	}
	if h.V != Version {
		return nil, fmt.Errorf("audit: head: %w: unsupported version %d", ErrMalformed, h.V)
	}
	if !isHash(h.Hash) {
		return nil, fmt.Errorf("audit: head: %w: hash is not a hex SHA-256", ErrMalformed)
	}
	if err := checkTime(h.Time); err != nil {
		return nil, fmt.Errorf("audit: head: %w", err)
	}
	if err := verifySig(v, h.Sig, h.KeyID, func() ([]byte, error) {
		u := h
		u.Sig = nil
		return json.Marshal(u)
	}); err != nil {
		return nil, fmt.Errorf("audit: head: %w", err)
	}
	return &h, nil
}

// readHeadFile reads and verifies a head file. A missing file returns
// (nil, nil).
func readHeadFile(path string, trusted []signing.PublicKey) (*Head, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("audit: read head: %w", err)
	}
	return ParseHead(data, trusted)
}

// writeHeadFile replaces the head file atomically: temporary file in the
// same directory (os.CreateTemp uses mode 0600), fsync, rename, fsync of the
// directory.
func writeHeadFile(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".audit-head-*.tmp")
	if err != nil {
		return fmt.Errorf("audit: create head: %w", err)
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("audit: write head: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("audit: sync head: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("audit: close head: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("audit: replace head: %w", err)
	}
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("audit: sync head directory: %w", err)
	}
	return nil
}

// verifySig checks a hybrid signature with v over the payload built by encode.
func verifySig(v *signing.Verifier, s *Sig, keyID string, encode func() ([]byte, error)) error {
	if s == nil || keyID == "" {
		return fmt.Errorf("%w: entry is not signed", ErrSignature)
	}
	payload, err := encode()
	if err != nil {
		return fmt.Errorf("%w: cannot encode signed payload", ErrMalformed)
	}
	if err := v.Verify(payload, []signing.Signature{s.signature(keyID)}); err != nil {
		return fmt.Errorf("%w: %w", ErrSignature, err)
	}
	return nil
}
