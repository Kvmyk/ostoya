package audit

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kvmyk/ostoya/internal/core/signing"
)

// VerifyError reports where verification failed. Detail never contains line
// content or key material.
type VerifyError struct {
	// Line is the 1-based line number, or 0 for checks on the whole log.
	Line int
	// Err is one of the package sentinel errors.
	Err error
	// Detail explains the failure.
	Detail string
	// cause is the underlying error, if any (for errors.Is/As).
	cause error
}

func (e *VerifyError) Error() string {
	if e.Line == 0 {
		return fmt.Sprintf("%v: %s", e.Err, e.Detail)
	}
	return fmt.Sprintf("line %d: %v: %s", e.Line, e.Err, e.Detail)
}

// Unwrap returns the sentinel error and, if present, the underlying cause.
func (e *VerifyError) Unwrap() []error {
	if e.cause == nil {
		return []error{e.Err}
	}
	return []error{e.Err, e.cause}
}

// newVerifyError builds a VerifyError from a wrapped error, keeping the
// message after the sentinel's own text as the detail.
func newVerifyError(line int, sentinel, err error) *VerifyError {
	detail := strings.TrimPrefix(err.Error(), sentinel.Error()+": ")
	return &VerifyError{Line: line, Err: sentinel, Detail: detail, cause: err}
}

// Result summarises a successful verification.
type Result struct {
	// Entries is the number of entries in the log.
	Entries uint64
	// LastHash is the hash of the last line, or GenesisHash for an empty log.
	LastHash string
	// HeadChecked reports whether the log was checked against a head.
	HeadChecked bool
	// BeyondHead is the number of entries after the head's entry. The writer
	// leaves at most one after a crash between append and head update.
	BeyondHead uint64
}

// Verify reads a whole log and checks every entry: canonical encoding,
// contiguous sequence numbers from 0, the hash chain and the hybrid
// signature against trusted keys (any one trusted key suffices per entry).
//
// If head is not nil the log must also contain the head's entry with the
// head's hash; a log that ends earlier fails with ErrTruncated. Pass a head
// obtained from ParseHead. Without a head, entries cut from the end of the
// log cannot be detected.
func Verify(ctx context.Context, r io.Reader, trusted []signing.PublicKey, head *Head) (Result, error) {
	return verify(ctx, r, trusted, head, nil)
}

// verify is Verify that also calls fn with each entry once its encoding,
// sequence, chain link and signature have been checked.
func verify(ctx context.Context, r io.Reader, trusted []signing.PublicKey, head *Head, fn func(Entry) error) (Result, error) {
	v, err := signing.NewVerifier(signing.PurposeAudit, 1, trusted)
	if err != nil {
		return Result{}, fmt.Errorf("audit: verifier: %w", err)
	}
	br := bufio.NewReaderSize(r, 16<<10)
	res := Result{LastHash: GenesisHash}
	headHash := ""
	for lineNo := 1; ; lineNo++ {
		if lineNo%256 == 1 {
			if err := ctx.Err(); err != nil {
				return Result{}, fmt.Errorf("audit: verify: %w", err)
			}
		}
		line, err := readLine(br)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Result{}, newVerifyError(lineNo, ErrMalformed, err)
		}
		e, err := decodeEntry(line)
		if err != nil {
			return Result{}, newVerifyError(lineNo, ErrMalformed, err)
		}
		if e.Seq != res.Entries {
			detail := fmt.Sprintf("expected seq %d, found %d", res.Entries, e.Seq)
			if e.Seq > res.Entries {
				detail += " (entries deleted)"
			} else {
				detail += " (entries reordered or duplicated)"
			}
			return Result{}, &VerifyError{Line: lineNo, Err: ErrSequence, Detail: detail}
		}
		if e.Prev != res.LastHash {
			return Result{}, &VerifyError{Line: lineNo, Err: ErrChain, Detail: "prev does not match the hash of the previous line"}
		}
		if err := verifySig(v, e.Sig, e.KeyID, func() ([]byte, error) {
			u := e
			u.Sig = nil
			return json.Marshal(u)
		}); err != nil {
			return Result{}, newVerifyError(lineNo, ErrSignature, err)
		}
		if fn != nil {
			if err := fn(e); err != nil {
				return Result{}, fmt.Errorf("audit: scan line %d: %w", lineNo, err)
			}
		}
		res.LastHash = lineHash(line)
		if head != nil && e.Seq == head.Seq {
			headHash = res.LastHash
		}
		res.Entries++
	}
	if head != nil {
		res.HeadChecked = true
		if res.Entries == 0 || head.Seq > res.Entries-1 {
			return Result{}, &VerifyError{Err: ErrTruncated, Detail: fmt.Sprintf("log has %d entries, head records seq %d", res.Entries, head.Seq)}
		}
		if headHash != head.Hash {
			return Result{}, &VerifyError{Err: ErrHeadMismatch, Detail: fmt.Sprintf("entry seq %d differs from the head", head.Seq)}
		}
		res.BeyondHead = res.Entries - 1 - head.Seq
	}
	return res, nil
}

// VerifyFile verifies the log at logPath. If headPath is not empty, the head
// file is verified too and is required as soon as the log has entries.
func VerifyFile(ctx context.Context, logPath, headPath string, trusted []signing.PublicKey) (Result, error) {
	return Scan(ctx, logPath, headPath, trusted, nil)
}

// Scan verifies the log at logPath exactly like VerifyFile and calls fn with
// every entry after that entry's encoding, sequence, chain link and signature
// were checked. Checks on the whole log (the head) run after the last entry,
// so a caller may use what fn collected only if Scan returns nil. An error
// from fn stops the scan and is returned wrapped. A missing log is an error
// that matches os.ErrNotExist.
func Scan(ctx context.Context, logPath, headPath string, trusted []signing.PublicKey, fn func(Entry) error) (Result, error) {
	var head *Head
	if headPath != "" {
		h, err := readHeadFile(headPath, trusted)
		if err != nil {
			return Result{}, err
		}
		head = h
	}
	f, err := os.Open(filepath.Clean(logPath))
	if err != nil {
		return Result{}, fmt.Errorf("audit: open log: %w", err)
	}
	defer func() { _ = f.Close() }()
	res, err := verify(ctx, f, trusted, head, fn)
	if err != nil {
		return Result{}, err
	}
	if headPath != "" && head == nil && res.Entries > 0 {
		return Result{}, &VerifyError{Err: ErrHeadMissing, Detail: fmt.Sprintf("log has %d entries", res.Entries)}
	}
	return res, nil
}

var (
	errLineTooLong  = fmt.Errorf("line longer than %d bytes", MaxLineSize)
	errUnterminated = errors.New("last line is not terminated (partial write or truncation)")
	errEmptyLine    = errors.New("empty line")
)

// readLine returns the next line without its newline, io.EOF at a clean end
// of input, or an error for over-long, empty or unterminated lines.
func readLine(br *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := br.ReadSlice('\n')
		if len(buf)+len(chunk) > MaxLineSize+1 {
			return nil, errLineTooLong
		}
		buf = append(buf, chunk...)
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			if len(buf) == 0 {
				return nil, io.EOF
			}
			return nil, errUnterminated
		case err != nil:
			return nil, fmt.Errorf("read: %w", err)
		}
		line := buf[:len(buf)-1]
		if len(line) == 0 {
			return nil, errEmptyLine
		}
		return line, nil
	}
}
