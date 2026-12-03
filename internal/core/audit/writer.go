package audit

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Kvmyk/ostoya/internal/core/signing"
)

// Event is what callers record. The writer adds seq, time, prev, key_id and
// the signature. Data must never hold secrets: the log is not a secret store.
type Event struct {
	Actor  string
	Action string
	Target string
	Data   map[string]string
}

// Options tune a Writer. The zero value is ready to use.
type Options struct {
	// HeadPath is the head checkpoint file. Default: HeadPathFor(logPath).
	HeadPath string
	// Now returns the current time. Default: time.Now. Used by tests.
	Now func() time.Time
}

// Writer appends signed entries to an audit log. It is safe for concurrent
// use within one process. Only one Writer may own a log at a time.
type Writer struct {
	mu       sync.Mutex
	f        *os.File
	key      *signing.PrivateKey
	keyID    string
	headPath string
	now      func() time.Time
	next     uint64
	prev     string
	broken   error
}

// Open verifies the existing log (and head) at path with key's public half
// and opens it for appending. It refuses to open a log that does not verify,
// that is shorter than its head, or that has entries but no head. A missing
// log is created with mode 0600.
func Open(ctx context.Context, path string, key *signing.PrivateKey, opts Options) (*Writer, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("audit: open: %w", err)
	}
	pub := key.Public()
	if pub.IsZero() {
		return nil, fmt.Errorf("audit: open: %w", signing.ErrInvalidKey)
	}
	clean := filepath.Clean(path)
	headPath := opts.HeadPath
	if headPath == "" {
		headPath = HeadPathFor(clean)
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}

	res, err := verifyForOpen(ctx, clean, headPath, []signing.PublicKey{pub})
	if err != nil {
		return nil, fmt.Errorf("audit: refusing to append to %s: %w", clean, err)
	}
	f, err := os.OpenFile(clean, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: open log: %w", err)
	}
	w := &Writer{
		f:        f,
		key:      key,
		keyID:    pub.ID(),
		headPath: headPath,
		now:      now,
		next:     res.Entries,
		prev:     res.LastHash,
	}
	if res.BeyondHead > 0 {
		// A crash left the head behind the log; move it to the last entry.
		if err := w.updateHead(res.Entries-1, res.LastHash, w.timestamp()); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	return w, nil
}

// verifyForOpen verifies an existing log, treating a missing log as empty
// unless a head exists (then the log was removed: ErrTruncated).
func verifyForOpen(ctx context.Context, logPath, headPath string, trusted []signing.PublicKey) (Result, error) {
	if _, err := os.Lstat(logPath); errors.Is(err, os.ErrNotExist) {
		head, herr := readHeadFile(headPath, trusted)
		if herr != nil {
			return Result{}, herr
		}
		if head != nil {
			return Result{}, &VerifyError{Err: ErrTruncated, Detail: fmt.Sprintf("log file missing, head records seq %d", head.Seq)}
		}
		return Result{LastHash: GenesisHash}, nil
	}
	return VerifyFile(ctx, logPath, headPath, trusted)
}

// Append signs ev as the next entry, appends it with a single write, syncs
// the file and replaces the head. It returns the written entry.
func (w *Writer) Append(ctx context.Context, ev Event) (Entry, error) {
	if err := ctx.Err(); err != nil {
		return Entry{}, fmt.Errorf("audit: append: %w", err)
	}
	if err := validateEvent(ev); err != nil {
		return Entry{}, err
	}
	data := maps.Clone(ev.Data)
	if data == nil {
		data = map[string]string{}
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return Entry{}, ErrClosed
	}
	if w.broken != nil {
		return Entry{}, fmt.Errorf("%w: %w", ErrBroken, w.broken)
	}

	e := Entry{
		V:      Version,
		Seq:    w.next,
		Time:   w.timestamp(),
		Actor:  ev.Actor,
		Action: ev.Action,
		Target: ev.Target,
		Data:   data,
		Prev:   w.prev,
		KeyID:  w.keyID,
	}
	line, err := sealEntry(w.key, e)
	if err != nil {
		return Entry{}, err
	}
	if len(line) > MaxLineSize {
		return Entry{}, fmt.Errorf("%w: entry is %d bytes, limit %d", ErrInvalidEvent, len(line), MaxLineSize)
	}
	if _, err := w.f.Write(append(line, '\n')); err != nil {
		w.broken = err
		return Entry{}, fmt.Errorf("audit: write entry: %w", err)
	}
	if err := w.f.Sync(); err != nil {
		w.broken = err
		return Entry{}, fmt.Errorf("audit: sync log: %w", err)
	}
	hash := lineHash(line)
	w.next++
	w.prev = hash

	written, err := decodeEntry(line)
	if err != nil {
		w.broken = err
		return Entry{}, fmt.Errorf("audit: re-read entry: %w", err)
	}
	if err := w.updateHead(e.Seq, hash, e.Time); err != nil {
		// The entry is in the log; the next Open moves the head forward.
		w.broken = err
		return written, err
	}
	return written, nil
}

// Close closes the log. Further appends fail with ErrClosed. Closing twice
// is not an error.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return nil
	}
	err := w.f.Close()
	w.f = nil
	if err != nil {
		return fmt.Errorf("audit: close log: %w", err)
	}
	return nil
}

func (w *Writer) timestamp() string {
	return w.now().UTC().Format(time.RFC3339Nano)
}

func (w *Writer) updateHead(seq uint64, hash, ts string) error {
	data, err := sealHead(w.key, Head{V: Version, Seq: seq, Hash: hash, Time: ts, KeyID: w.keyID})
	if err != nil {
		return err
	}
	return writeHeadFile(w.headPath, data)
}

func validateEvent(ev Event) error {
	if ev.Actor == "" || ev.Action == "" {
		return fmt.Errorf("%w: actor and action are required", ErrInvalidEvent)
	}
	for _, s := range []string{ev.Actor, ev.Action, ev.Target} {
		if !utf8.ValidString(s) {
			return fmt.Errorf("%w: text is not valid UTF-8", ErrInvalidEvent)
		}
	}
	for k, v := range ev.Data {
		if !utf8.ValidString(k) || !utf8.ValidString(v) {
			return fmt.Errorf("%w: data is not valid UTF-8", ErrInvalidEvent)
		}
	}
	return nil
}
