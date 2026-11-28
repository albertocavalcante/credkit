package lease

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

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

func TestCleanupContextDefaults(t *testing.T) {
	cases := []struct {
		name             string
		lockWait, cleanW time.Duration
		want             time.Duration
	}{
		{"long lock wait", time.Hour, 0, DefaultCleanupWait},
		{"unbounded lock wait", -1, 0, DefaultCleanupWait},
		{"short lock wait", time.Second, 0, time.Second},
		{"explicit", time.Hour, 3 * time.Second, 3 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &Provider[struct{}]{cfg: Config[struct{}]{LockWait: tc.lockWait, CleanupWait: tc.cleanW}}
			ctx, cancel := p.cleanupContext(t.Context())
			defer cancel()
			deadline, ok := ctx.Deadline()
			if !ok {
				t.Fatal("no deadline")
			}
			if got := time.Until(deadline); got > tc.want || got < tc.want-time.Second/2 {
				t.Fatalf("deadline in %v, want about %v", got, tc.want)
			}
		})
	}
}

// Without locking, Finish and Forget still work and say so.
func TestFinishAndForgetReportMissingLock(t *testing.T) {
	orig := lockAttempt
	lockAttempt = func(*os.File) (bool, error) { return false, errLockUnsupported }
	t.Cleanup(func() { lockAttempt = orig })

	type sess struct{ Token string }
	p, err := New(Config[sess]{
		Store:    secret.FileStore{Dir: filepath.Join(t.TempDir(), "s")},
		Key:      secret.Key{Service: "portal.example.com", Account: "alice"},
		LockDir:  filepath.Join(t.TempDir(), "l"),
		Codec:    JSONCodec[sess]{},
		SignIn:   func(context.Context) (sess, error) { return sess{Token: "t"}, nil },
		Classify: func(error, sess) Outcome { return Discard },
	})
	if err != nil {
		t.Fatal(err)
	}
	l, err := p.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Finish(t.Context(), errors.New("rejected")); err != nil {
		t.Fatalf("Finish() = %v", err)
	}
	var n int
	for _, w := range l.Warnings() {
		if errors.Is(w, ErrLockUnavailable) {
			n++
		}
	}
	if n != 2 { // one from Acquire, one from Finish
		t.Fatalf("ErrLockUnavailable warnings = %d, want 2: %v", n, l.Warnings())
	}
	warnings, err := p.ForgetWithWarnings(t.Context())
	if err != nil || len(warnings) != 1 || !errors.Is(warnings[0], ErrLockUnavailable) {
		t.Fatalf("ForgetWithWarnings() = %v, %v", warnings, err)
	}
}

// ctxStore is an in-memory secret.Store that, like real backends, refuses work
// once its context is done.
type ctxStore struct {
	mu   sync.Mutex
	data map[secret.Key][]byte
}

func (s *ctxStore) Put(ctx context.Context, k secret.Key, v []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data[k] = append([]byte(nil), v...)
	return nil
}

func (s *ctxStore) Get(ctx context.Context, k secret.Key) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.data[k]
	if !ok {
		return nil, secret.ErrNotFound
	}
	return append([]byte(nil), v...), nil
}

func (s *ctxStore) Delete(ctx context.Context, k secret.Key) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, k)
	return nil
}

// The entry changes that follow a failed Renew still land after the caller's
// context is cancelled (Ctrl-C mid-renewal), as Finish's do.
func TestRenewFailureWritesSurviveCancelledContext(t *testing.T) {
	type sess struct{ Token string }
	cases := []struct {
		name     string
		outcome  Outcome
		mode     renewMode
		wantGone bool
		wantFlag bool
	}{
		{"discard deletes", Discard, renewFallback, true, false},
		{"renew-next flags", RenewNext, renewExplicit, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := &ctxStore{data: map[secret.Key][]byte{}}
			p, err := New(Config[sess]{
				Store:   st,
				Key:     secret.Key{Service: "portal.example.com", Account: "alice"},
				LockDir: filepath.Join(t.TempDir(), "l"),
				Codec:   JSONCodec[sess]{},
				Renew:   func(context.Context, sess) (sess, error) { return sess{}, errors.New("rejected") },
				SignIn:  func(context.Context) (sess, error) { return sess{Token: "t"}, nil },
			})
			if err != nil {
				t.Fatal(err)
			}
			var warnings []error
			p.save(t.Context(), []byte(`{"Token":"t"}`), SignedIn, &warnings)
			e, ok := p.read(t.Context(), false, &warnings)
			if !ok || len(warnings) != 0 {
				t.Fatalf("seed: ok=%v warnings=%v", ok, warnings)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			p.recordRenewFailure(ctx, e, tc.outcome, tc.mode, &warnings)
			if len(warnings) != 0 {
				t.Fatalf("warnings = %v", warnings)
			}
			after, ok := p.read(t.Context(), false, &warnings)
			if ok == tc.wantGone || (ok && after.renewNext != tc.wantFlag) {
				t.Fatalf("after: present=%v renewNext=%v, want gone=%v flag=%v", ok, after.renewNext, tc.wantGone, tc.wantFlag)
			}
		})
	}
}
