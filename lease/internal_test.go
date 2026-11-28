package lease

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/albertocavalcante/credkit/secret"
)

// TestRunsWithoutLockWhereUnsupported covers platforms and filesystems that
// refuse advisory locks: the provider degrades to no locking plus a warning.
func TestRunsWithoutLockWhereUnsupported(t *testing.T) {
	orig := lockAttempt
	lockAttempt = func(*os.File) (bool, error) { return false, errLockUnsupported }
	t.Cleanup(func() { lockAttempt = orig })

	type sess struct{ Token string }
	p, err := New(Config[sess]{
		Store:   secret.FileStore{Dir: filepath.Join(t.TempDir(), "s")},
		Key:     secret.Key{Service: "portal.example.com", Account: "alice"},
		LockDir: filepath.Join(t.TempDir(), "l"),
		Codec:   JSONCodec[sess]{},
		SignIn:  func(context.Context) (sess, error) { return sess{Token: "t"}, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	l, err := p.Acquire(t.Context())
	if err != nil {
		t.Fatalf("Acquire() = %v", err)
	}
	if len(l.Warnings()) != 1 || !errors.Is(l.Warnings()[0], ErrLockUnavailable) {
		t.Fatalf("warnings = %v, want ErrLockUnavailable", l.Warnings())
	}
	if err := p.Forget(t.Context()); err != nil {
		t.Fatalf("Forget() = %v", err)
	}
}
