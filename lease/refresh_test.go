package lease_test

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/albertocavalcante/credkit/lease"
	"github.com/albertocavalcante/credkit/secret"
)

// refreshAfterIdle models a session that the server drops after ten idle
// minutes although it is stated to last an hour: refresh once it is older than
// that. The harness issues one-hour sessions, so a renewed one is not due.
func refreshAfterIdle(s session) (time.Time, bool) {
	return s.Expires.Add(-50 * time.Minute), !s.Expires.IsZero()
}

func withRefreshAt(c *lease.Config[session]) { c.RefreshAt = refreshAfterIdle }

// storedSource returns the source recorded in the stored envelope.
func storedSource(t *testing.T, st secret.Store) string {
	t.Helper()
	raw, err := st.Get(t.Context(), testKey)
	if err != nil {
		t.Fatal(err)
	}
	var env struct {
		Source string `json:"source"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	return env.Source
}

func TestAcquireEarlyRefresh(t *testing.T) {
	cases := []struct {
		name          string
		expiresIn     time.Duration // seeded session; zero means unknown expiry
		renewErr      error
		renewUser     string
		wantSource    lease.Source
		wantToken     string
		wantRenews    int32
		wantSignIns   int32
		wantWarnings  []error
		wantStored    string // token left in the store
		wantRenewNext bool
	}{
		{
			name: "due and renew succeeds", expiresIn: 30 * time.Minute,
			wantSource: lease.Renewed, wantToken: "cached+renewed", wantRenews: 1, wantStored: "cached+renewed",
		},
		{
			name: "due exactly now renews", expiresIn: 50 * time.Minute,
			wantSource: lease.Renewed, wantToken: "cached+renewed", wantRenews: 1, wantStored: "cached+renewed",
		},
		{
			name: "due and renew fails keep returns cached", expiresIn: 30 * time.Minute, renewErr: errNetwork,
			wantSource: lease.FromCache, wantToken: "cached", wantRenews: 1,
			wantWarnings: []error{lease.ErrRenewFailed, errNetwork}, wantStored: "cached",
		},
		{
			name: "due and renew fails renew-next returns cached", expiresIn: 30 * time.Minute, renewErr: errRenewNow,
			wantSource: lease.FromCache, wantToken: "cached", wantRenews: 1,
			wantWarnings: []error{lease.ErrRenewFailed, errRenewNow}, wantStored: "cached",
		},
		{
			name: "due and renew returns another identity returns cached", expiresIn: 30 * time.Minute, renewUser: "mallory",
			wantSource: lease.FromCache, wantToken: "cached", wantRenews: 1,
			wantWarnings: []error{lease.ErrRenewFailed, lease.ErrIdentityMismatch}, wantStored: "cached",
		},
		{
			name: "due and renew fails discard signs in", expiresIn: 30 * time.Minute, renewErr: errRejected,
			wantSource: lease.SignedIn, wantToken: "signin-1", wantRenews: 1, wantSignIns: 1,
			wantWarnings: []error{lease.ErrRenewFailed, errRejected}, wantStored: "signin-1",
		},
		{
			name: "not due is reused without renewing", expiresIn: 55 * time.Minute,
			wantSource: lease.FromCache, wantToken: "cached", wantStored: "cached",
		},
		{
			name: "refresh time unknown is reused", expiresIn: 0,
			wantSource: lease.FromCache, wantToken: "cached", wantStored: "cached",
		},
		{
			name: "inside the margin keeps the old fallback to sign-in", expiresIn: 30 * time.Second, renewErr: errNetwork,
			wantSource: lease.SignedIn, wantToken: "signin-1", wantRenews: 1, wantSignIns: 1,
			wantWarnings: []error{lease.ErrRenewFailed}, wantStored: "signin-1",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := newMem()
			h := newHarness(t, st, withRefreshAt)
			h.renewErr = tc.renewErr
			if tc.renewUser != "" {
				h.renewUser = tc.renewUser
			}
			seed := session{User: "alice", Token: "cached"}
			if tc.expiresIn != 0 {
				seed.Expires = t0.Add(tc.expiresIn)
			}
			h.seed(t, seed)

			l, err := h.provider.Acquire(t.Context())
			if err != nil {
				t.Fatalf("Acquire() = %v", err)
			}
			if l.Source() != tc.wantSource || l.Session().Token != tc.wantToken {
				t.Fatalf("got %v/%q, want %v/%q", l.Source(), l.Session().Token, tc.wantSource, tc.wantToken)
			}
			if h.renews.Load() != tc.wantRenews || h.signIns.Load() != tc.wantSignIns {
				t.Fatalf("renews=%d signIns=%d, want %d/%d", h.renews.Load(), h.signIns.Load(), tc.wantRenews, tc.wantSignIns)
			}
			for _, w := range tc.wantWarnings {
				if !hasWarning(l, w) {
					t.Errorf("missing warning %v in %v", w, l.Warnings())
				}
			}
			if len(tc.wantWarnings) == 0 && len(l.Warnings()) != 0 {
				t.Errorf("unexpected warnings %v", l.Warnings())
			}
			if s, ok := h.stored(t); !ok || s.Token != tc.wantStored {
				t.Fatalf("stored = %+v, %v; want token %q", s, ok, tc.wantStored)
			}
			if got := h.provider.Status(t.Context()).RenewNext; got != tc.wantRenewNext {
				t.Fatalf("stored RenewNext = %v, want %v", got, tc.wantRenewNext)
			}
		})
	}
}

// The unlocked fast path must not hand out a session whose refresh is due: with
// the lock held elsewhere, a due session waits for the lock (and times out
// here), while a session that is not due is served from the cache at once.
func TestFastPathDoesNotBypassDueRefresh(t *testing.T) {
	shared := filepath.Join(t.TempDir(), "locks")
	started, release := make(chan struct{}), make(chan struct{})
	holder := newHarness(t, newMem(), func(c *lease.Config[session]) {
		c.LockDir = shared
		c.SignIn = func(context.Context) (session, error) {
			close(started)
			<-release
			return session{User: "alice", Token: "x", Expires: t0.Add(time.Hour)}, nil
		}
	})
	done := make(chan error, 1)
	go func() { _, err := holder.provider.Acquire(t.Context()); done <- err }()
	<-started
	defer func() {
		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}()

	cases := []struct {
		name      string
		expiresIn time.Duration
		wantErr   error
	}{
		{"due waits for the lock", 30 * time.Minute, lease.ErrLockTimeout},
		{"not due uses the fast path", 55 * time.Minute, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			waiter := newHarness(t, newMem(), withRefreshAt, func(c *lease.Config[session]) {
				c.LockDir = shared
				c.LockWait = 100 * time.Millisecond
			})
			waiter.seed(t, session{User: "alice", Token: "cached", Expires: t0.Add(tc.expiresIn)})
			l, err := waiter.provider.Acquire(t.Context())
			if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && err != nil) {
				t.Fatalf("Acquire() = %v, want %v", err, tc.wantErr)
			}
			if err == nil && l.Source() != lease.FromCache {
				t.Fatalf("source = %v, want cache", l.Source())
			}
			if waiter.renews.Load() != 0 || waiter.signIns.Load() != 0 {
				t.Fatalf("renews=%d signIns=%d, want 0/0", waiter.renews.Load(), waiter.signIns.Load())
			}
		})
	}
}

func TestStatusReportsRefreshDue(t *testing.T) {
	cases := []struct {
		name      string
		expiresIn time.Duration
		wantDue   bool
		wantFresh bool
	}{
		{"due and still fresh", 30 * time.Minute, true, true},
		{"not due", 55 * time.Minute, false, true},
		{"due and inside the margin", 30 * time.Second, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, newMem(), withRefreshAt)
			h.seed(t, session{User: "alice", Token: "cached", Expires: t0.Add(tc.expiresIn)})
			got := h.provider.Status(t.Context())
			if !got.Present || got.RefreshDue != tc.wantDue || got.Fresh != tc.wantFresh {
				t.Fatalf("Status() = %+v, want RefreshDue=%v Fresh=%v", got, tc.wantDue, tc.wantFresh)
			}
			if h.renews.Load() != 0 {
				t.Fatal("Status renewed")
			}
		})
	}
	plain := newHarness(t, newMem())
	plain.seed(t, session{User: "alice", Token: "cached", Expires: t0.Add(30 * time.Minute)})
	if plain.provider.Status(t.Context()).RefreshDue {
		t.Fatal("RefreshDue without RefreshAt")
	}
}

func TestNewRejectsRefreshAtWithoutRenew(t *testing.T) {
	_, err := lease.New(lease.Config[session]{
		Store: newMem(), Key: testKey, LockDir: t.TempDir(),
		Codec:     lease.JSONCodec[session]{},
		SignIn:    func(context.Context) (session, error) { return session{}, nil },
		RefreshAt: refreshAfterIdle,
	})
	if !errors.Is(err, lease.ErrInvalidConfig) {
		t.Fatalf("New() = %v, want ErrInvalidConfig", err)
	}
}

func TestRefresh(t *testing.T) {
	cases := []struct {
		name          string
		raw           string   // stored bytes instead of a seeded session
		seed          *session // nil and no raw: empty store
		renewNext     bool     // seed with the RenewNext flag
		renewErr      error
		renewUser     string
		wantErrs      []error
		wantToken     string // lease token on success
		wantStored    string // "" means no entry
		wantRenewNext bool
		wantRenews    int32
	}{
		{name: "missing entry", wantErrs: []error{lease.ErrNoSession}},
		{
			name: "corrupt entry is removed", raw: "garbage",
			wantErrs: []error{lease.ErrNoSession, lease.ErrCorruptEntry},
		},
		{
			name: "identity mismatch is removed", seed: &session{User: "bob", Token: "bobs", Expires: t0.Add(time.Hour)},
			wantErrs: []error{lease.ErrNoSession, lease.ErrIdentityMismatch},
		},
		{
			name: "fresh session renews anyway", seed: &session{User: "alice", Token: "cached", Expires: t0.Add(55 * time.Minute)},
			wantToken: "cached+renewed", wantStored: "cached+renewed", wantRenews: 1,
		},
		{
			name: "expired session renews", seed: &session{User: "alice", Token: "cached", Expires: t0.Add(-time.Hour)},
			wantToken: "cached+renewed", wantStored: "cached+renewed", wantRenews: 1,
		},
		{
			name: "success clears renew-next", seed: &session{User: "alice", Token: "cached", Expires: t0.Add(time.Hour)},
			renewNext: true, wantToken: "cached+renewed", wantStored: "cached+renewed", wantRenews: 1,
		},
		{
			name: "failure keep leaves the entry", seed: &session{User: "alice", Token: "cached", Expires: t0.Add(time.Hour)},
			renewErr: errNetwork, wantErrs: []error{lease.ErrRenewFailed, errNetwork}, wantStored: "cached", wantRenews: 1,
		},
		{
			name: "failure discard removes the entry", seed: &session{User: "alice", Token: "cached", Expires: t0.Add(time.Hour)},
			renewErr: errRejected, wantErrs: []error{lease.ErrRenewFailed, errRejected}, wantRenews: 1,
		},
		{
			name: "failure renew-next flags the entry", seed: &session{User: "alice", Token: "cached", Expires: t0.Add(time.Hour)},
			renewErr: errRenewNow, wantErrs: []error{lease.ErrRenewFailed, errRenewNow},
			wantStored: "cached", wantRenewNext: true, wantRenews: 1,
		},
		{
			name: "renewed session for another identity", seed: &session{User: "alice", Token: "cached", Expires: t0.Add(time.Hour)},
			renewUser: "mallory", wantErrs: []error{lease.ErrRenewFailed, lease.ErrIdentityMismatch}, wantStored: "cached", wantRenews: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := newMem()
			h := newHarness(t, st)
			h.renewErr = tc.renewErr
			if tc.renewUser != "" {
				h.renewUser = tc.renewUser
			}
			switch {
			case tc.raw != "":
				_ = st.Put(t.Context(), testKey, []byte(tc.raw))
			case tc.seed != nil:
				payload, _ := json.Marshal(*tc.seed)
				raw, _ := json.Marshal(map[string]any{"v": 1, "renew_next": tc.renewNext, "source": "signed-in", "session": payload})
				_ = st.Put(t.Context(), testKey, raw)
			}

			l, err := h.provider.Refresh(t.Context())
			for _, want := range tc.wantErrs {
				if !errors.Is(err, want) {
					t.Errorf("Refresh() = %v, want it to wrap %v", err, want)
				}
			}
			if len(tc.wantErrs) == 0 {
				if err != nil {
					t.Fatalf("Refresh() = %v", err)
				}
				if l.Source() != lease.Renewed || l.Session().Token != tc.wantToken {
					t.Fatalf("got %v/%q, want renewed/%q", l.Source(), l.Session().Token, tc.wantToken)
				}
				if len(l.Warnings()) != 0 {
					t.Errorf("unexpected warnings %v", l.Warnings())
				}
				if got := storedSource(t, st); got != lease.Renewed.String() {
					t.Errorf("stored source = %q, want %q", got, lease.Renewed)
				}
			} else if l != nil {
				t.Fatal("Refresh returned a lease with an error")
			}
			if h.signIns.Load() != 0 {
				t.Fatalf("Refresh signed in %d times", h.signIns.Load())
			}
			if h.renews.Load() != tc.wantRenews {
				t.Fatalf("renews = %d, want %d", h.renews.Load(), tc.wantRenews)
			}
			s, ok := h.stored(t)
			if tc.wantStored == "" {
				if ok {
					t.Fatalf("entry left behind: %+v", s)
				}
				return
			}
			if !ok || s.Token != tc.wantStored {
				t.Fatalf("stored = %+v, %v; want token %q", s, ok, tc.wantStored)
			}
			if got := h.provider.Status(t.Context()).RenewNext; got != tc.wantRenewNext {
				t.Fatalf("stored RenewNext = %v, want %v", got, tc.wantRenewNext)
			}
		})
	}
}

// After a RenewNext failure, the next Acquire renews rather than reusing the
// flagged session.
func TestRefreshRenewNextThenAcquireRenews(t *testing.T) {
	h := newHarness(t, newMem())
	h.seed(t, session{User: "alice", Token: "cached", Expires: t0.Add(time.Hour)})
	h.renewErr = errRenewNow
	if _, err := h.provider.Refresh(t.Context()); !errors.Is(err, errRenewNow) {
		t.Fatalf("Refresh() = %v", err)
	}
	h.renewErr = nil
	l, err := h.provider.Acquire(t.Context())
	if err != nil || l.Source() != lease.Renewed || h.signIns.Load() != 0 {
		t.Fatalf("Acquire() source=%v signIns=%d err=%v", l.Source(), h.signIns.Load(), err)
	}
}

func TestRefreshWithoutRenewIsAConfigError(t *testing.T) {
	h := newHarness(t, newMem(), func(c *lease.Config[session]) { c.Renew = nil })
	h.seed(t, session{User: "alice", Token: "cached", Expires: t0.Add(time.Hour)})
	if _, err := h.provider.Refresh(t.Context()); !errors.Is(err, lease.ErrInvalidConfig) {
		t.Fatalf("Refresh() = %v, want ErrInvalidConfig", err)
	}
	if h.signIns.Load() != 0 {
		t.Fatal("Refresh signed in")
	}
}

// A failed save does not fail Refresh: the renewed session is returned with a
// warning, as Acquire does.
func TestRefreshSaveFailureIsAWarning(t *testing.T) {
	st := newMem()
	h := newHarness(t, st)
	h.seed(t, session{User: "alice", Token: "cached", Expires: t0.Add(time.Hour)})
	st.failPut = errors.New("disk full")
	l, err := h.provider.Refresh(t.Context())
	if err != nil {
		t.Fatalf("Refresh() = %v", err)
	}
	if l.Source() != lease.Renewed || !hasWarning(l, lease.ErrBackendUnavailable) {
		t.Fatalf("source=%v warnings=%v", l.Source(), l.Warnings())
	}
}

// concurrentProviders builds n providers over one file store and lock
// directory, all renewing through renew.
func concurrentProviders(t *testing.T, n int, renew func(context.Context, session) (session, error)) []*lease.Provider[session] {
	t.Helper()
	dir := t.TempDir()
	ps := make([]*lease.Provider[session], n)
	for i := range ps {
		p, err := lease.New(lease.Config[session]{
			Store:     secret.FileStore{Dir: filepath.Join(dir, "sessions")},
			Key:       testKey,
			LockDir:   filepath.Join(dir, "locks"),
			Clock:     func() time.Time { return t0 },
			Margin:    time.Minute,
			Codec:     lease.JSONCodec[session]{},
			Expiry:    func(s session) (time.Time, bool) { return s.Expires, true },
			RefreshAt: refreshAfterIdle,
			Renew:     renew,
			SignIn: func(context.Context) (session, error) {
				t.Error("SignIn called")
				return session{}, errors.New("unexpected sign-in")
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		ps[i] = p
	}
	seed := session{User: "alice", Token: "cached", Expires: t0.Add(30 * time.Minute)}
	payload, _ := json.Marshal(seed)
	raw, _ := json.Marshal(map[string]any{"v": 1, "session": payload})
	if err := (secret.FileStore{Dir: filepath.Join(dir, "sessions")}).Put(t.Context(), testKey, raw); err != nil {
		t.Fatal(err)
	}
	return ps
}

// slowRenew renews after a pause and records how many renewals overlapped.
type slowRenew struct {
	calls, inFlight atomic.Int32
	mu              sync.Mutex
	maxInFlight     int32
}

func (r *slowRenew) renew(_ context.Context, old session) (session, error) {
	r.calls.Add(1)
	n := r.inFlight.Add(1)
	r.mu.Lock()
	r.maxInFlight = max(r.maxInFlight, n)
	r.mu.Unlock()
	time.Sleep(50 * time.Millisecond)
	r.inFlight.Add(-1)
	return session{User: old.User, Token: "renewed", Expires: t0.Add(time.Hour)}, nil
}

func TestConcurrentEarlyRefreshRenewsOnce(t *testing.T) {
	r := &slowRenew{}
	ps := concurrentProviders(t, 6, r.renew)
	var wg sync.WaitGroup
	for _, p := range ps {
		wg.Go(func() {
			l, err := p.Acquire(t.Context())
			if err != nil || l.Session().Token != "renewed" {
				t.Errorf("Acquire() = %v", err)
			}
		})
	}
	wg.Wait()
	if got := r.calls.Load(); got != 1 {
		t.Fatalf("Renew ran %d times, want 1: later callers must re-read the renewed session", got)
	}
}

func TestConcurrentRefreshIsSerialized(t *testing.T) {
	r := &slowRenew{}
	ps := concurrentProviders(t, 4, r.renew)
	var wg sync.WaitGroup
	for _, p := range ps {
		wg.Go(func() {
			l, err := p.Refresh(t.Context())
			if err != nil || l.Source() != lease.Renewed {
				t.Errorf("Refresh() = %v", err)
			}
		})
	}
	wg.Wait()
	if got := r.calls.Load(); got != 4 {
		t.Fatalf("Renew ran %d times, want 4 (Refresh always renews)", got)
	}
	if r.maxInFlight != 1 {
		t.Fatalf("up to %d renewals overlapped, want 1", r.maxInFlight)
	}
}
