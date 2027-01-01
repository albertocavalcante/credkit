// Package audit provides structured, append-only audit logging for credential operations.
//
// Entries are written as JSON lines to a log file, enabling cross-tool audit trails.
package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync"
	"time"

	"github.com/albertocavalcante/credkit/internal/filelock"
	"github.com/albertocavalcante/credkit/store"
)

// MaxEntrySize is the maximum encoded JSON size of an audit entry, excluding
// its line ending. Log and Query share this bound to keep records readable
// while limiting the memory used to scan an individual record.
const MaxEntrySize = 1024 * 1024

// ErrEntryTooLarge is returned when an encoded audit entry exceeds MaxEntrySize.
var ErrEntryTooLarge = errors.New("audit entry exceeds maximum size")

// Entry represents a single audit log record.
type Entry struct {
	Timestamp time.Time `json:"ts"`
	Action    string    `json:"action"`     // issue, revoke, validate, rotate, login, logout
	Provider  string    `json:"provider"`   // sonarcloud, cloudflare, bitwarden, etc.
	TokenName string    `json:"token_name"` // identifier of the affected token
	Success   bool      `json:"success"`
	Error     string    `json:"error,omitempty"`
	Source    string    `json:"source"` // issuing tool: sonar-cli, flare, cofre
}

// Logger writes audit entries to a JSON-lines file.
type Logger struct {
	path string
	mu   sync.Mutex
}

// NewLogger creates a logger that appends entries to the given file.
func NewLogger(path string) *Logger {
	return &Logger{path: path}
}

// Log appends an entry to the audit log. Thread-safe. Loggers of the same file
// coordinate through an advisory lock on path + ".lock". After a cut-off line
// the entry starts on a new one.
func (l *Logger) Log(e Entry) error {
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}

	data, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("marshal audit entry: %w", err)
	}
	if len(data) > MaxEntrySize {
		return ErrEntryTooLarge
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	f, err := store.OpenAppendSecure(l.path)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	defer func() { _ = f.Close() }()

	// A crash or a full disk can leave half a line, which would swallow this
	// entry. The lock keeps another logger's write in progress from looking
	// like one; without it the worst case is a blank line, which Query skips.
	if unlock, locked := l.lock(); locked {
		defer unlock()
	}
	if endsMidLine(f, l.path) {
		data = append([]byte{'\n'}, data...)
	}

	data = append(data, '\n')
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write audit entry: %w", err)
	}
	return nil
}

// lockWait bounds the wait for another logger, which holds the lock only for
// one write.
const lockWait = 2 * time.Second

// lock takes the advisory lock that all loggers of this file share, on a file
// beside it: on Windows a lock on the log itself would block Query. An entry
// matters more than the lock, so a failure only reports false.
func (l *Logger) lock() (unlock func(), ok bool) {
	f, err := store.OpenLockSecure(l.path + ".lock")
	if err != nil {
		return nil, false
	}
	for deadline := time.Now().Add(lockWait); ; time.Sleep(5 * time.Millisecond) {
		locked, err := filelock.TryLock(f)
		if locked {
			return func() {
				_ = filelock.Unlock(f)
				_ = f.Close()
			}, true
		}
		if err != nil || time.Now().After(deadline) {
			_ = f.Close()
			return nil, false
		}
	}
}

// endsMidLine reports whether the log's last byte is not a newline. f is the
// open log, which is write-only; path is read only while it names that file.
func endsMidLine(f *os.File, path string) bool {
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return false
	}
	r, err := os.Open(path) //nolint:gosec // path from Logger, not user input
	if err != nil {
		return false
	}
	defer func() { _ = r.Close() }()
	opened, err := r.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return false
	}
	last := []byte{0}
	_, err = r.ReadAt(last, info.Size()-1)
	return err == nil && last[0] != '\n'
}

// Query reads entries from the audit log, filtered by time and optionally by provider.
// Pass an empty provider to return all entries.
func (l *Logger) Query(since time.Time, provider string) ([]Entry, error) {
	f, err := os.Open(l.path) //nolint:gosec // path from Logger, not user input
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	defer func() { _ = f.Close() }()

	var entries []Entry
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), MaxEntrySize+2)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) > MaxEntrySize {
			return entries, ErrEntryTooLarge
		}
		if len(line) == 0 {
			continue
		}

		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			continue // skip malformed lines
		}

		if e.Timestamp.Before(since) {
			continue
		}
		if provider != "" && e.Provider != provider {
			continue
		}
		entries = append(entries, e)
	}

	if err := scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return entries, fmt.Errorf("scan audit log: %w", ErrEntryTooLarge)
		}
		return entries, fmt.Errorf("scan audit log: %w", err)
	}
	return entries, nil
}
