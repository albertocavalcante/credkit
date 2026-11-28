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

// storedEnv is the provider state of the stored envelope.
type storedEnv struct {
	Source         string    `json:"source"`
	SavedAt        time.Time `json:"saved_at"`
	RenewNext      bool      `json:"renew_next"`
	RefreshRetryAt time.Time `json:"refresh_retry_at"`
}

func readEnv(t *testing.T, st secret.Store) storedEnv {
	t.Helper()
	raw, err := st.Get(t.Context(), testKey)
	if err != nil {
		t.Fatal(err)
	}
	var env storedEnv
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	return env
}

func storedSource(t *testing.T, st secret.Store) string { t.Helper(); return readEnv(t, st).Source }

// seedEnv stores s in an envelope with the given extra provider fields.
func seedEnv(t *testing.T, st secret.Store, s session, extra map[string]any) {
	t.Helper()
	payload, _ := json.Marshal(s)
	env := map[string]any{"v": 1, "session": payload}
	for k, v := range extra {
		env[k] = v
	}
	raw, _ := json.Marshal(env)
	if err := st.Put(t.Context(), testKey, raw); err != nil {
		t.Fatal(err)
	}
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
		wantHoldOff   bool // a failed early renewal holds off the next one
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
			wantWarnings: []error{lease.ErrRenewFailed, errNetwork}, wantStored: "cached", wantHoldOff: true,
		},
		{
			name: "due and renew fails renew-next returns cached", expiresIn: 30 * time.Minute, renewErr: errRenewNow,
			wantSource: lease.FromCache, wantToken: "cached", wantRenews: 1,
			wantWarnings: []error{lease.ErrRenewFailed, errRenewNow}, wantStored: "cached", wantHoldOff: true,
		},
		{
			name: "due and renew returns another identity returns cached", expiresIn: 30 * time.Minute, renewUser: "mallory",
			wantSource: lease.FromCache, wantToken: "cached", wantRenews: 1,
			wantWarnings: []error{lease.ErrRenewFailed, lease.ErrIdentityMismatch}, wantStored: "cached", wantHoldOff: true,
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
			wantRetry := time.Time{}
			if tc.wantHoldOff {
				wantRetry = t0.Add(lease.DefaultRefreshRetry)
			}
			if got := readEnv(t, st).RefreshRetryAt; !got.Equal(wantRetry) {
				t.Fatalf("stored refresh_retry_at = %v, want %v", got, wantRetry)
			}
		})
	}
}

// The unlocked fast path must not hand out a session whose refresh is due, but
// a due session that is still valid must not wait behind another process that
// holds the lock (such as a slow keep-alive Refresh): Acquire tries the lock
// once and, when it is busy, returns the cached session with a warning.
func TestDueRefreshDoesNotWaitForBusyLock(t *testing.T) {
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
		name         string
		expiresIn    time.Duration
		wantWarnings []error
	}{
		{"due tries the lock once and keeps the cache", 30 * time.Minute, []error{lease.ErrRefreshSkipped, lease.ErrLockTimeout}},
		{"not due uses the fast path", 55 * time.Minute, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			waiter := newHarness(t, newMem(), withRefreshAt, func(c *lease.Config[session]) {
				c.LockDir = shared
				c.LockWait = 5 * time.Second
			})
			waiter.seed(t, session{User: "alice", Token: "cached", Expires: t0.Add(tc.expiresIn)})
			start := time.Now()
			l, err := waiter.provider.Acquire(t.Context())
			if err != nil {
				t.Fatalf("Acquire() = %v", err)
			}
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("Acquire waited %v for a busy lock", elapsed)
			}
			if l.Source() != lease.FromCache || l.Session().Token != "cached" {
				t.Fatalf("got %v/%q, want cache/cached", l.Source(), l.Session().Token)
			}
			for _, w := range tc.wantWarnings {
				if !hasWarning(l, w) {
					t.Errorf("missing warning %v in %v", w, l.Warnings())
				}
			}
			if len(tc.wantWarnings) == 0 && len(l.Warnings()) != 0 {
				t.Errorf("unexpected warnings %v", l.Warnings())
			}
			if hasWarning(l, lease.ErrRenewFailed) {
				t.Errorf("Renew was never called, yet warnings say it failed: %v", l.Warnings())
			}
			if waiter.renews.Load() != 0 || waiter.signIns.Load() != 0 {
				t.Fatalf("renews=%d signIns=%d, want 0/0", waiter.renews.Load(), waiter.signIns.Load())
			}
		})
	}
}

// A store that fails the locked re-read must not make Acquire sign in when
// the fast path already holds a valid session whose refresh is due.
func TestDueRefreshSurvivesLockedReadFailure(t *testing.T) {
	st := newMem()
	h := newHarness(t, st, withRefreshAt)
	h.seed(t, session{User: "alice", Token: "cached", Expires: t0.Add(30 * time.Minute)})
	st.getErrAt = map[int]error{2: errors.New("keychain locked")} // 1: fast path, 2: locked re-read
	l, err := h.provider.Acquire(t.Context())
	if err != nil {
		t.Fatalf("Acquire() = %v", err)
	}
	if l.Source() != lease.FromCache || l.Session().Token != "cached" {
		t.Fatalf("got %v/%q, want cache/cached", l.Source(), l.Session().Token)
	}
	if !hasWarning(l, lease.ErrRefreshSkipped) || !hasWarning(l, lease.ErrBackendUnavailable) || hasWarning(l, lease.ErrRenewFailed) {
		t.Fatalf("warnings = %v, want ErrRefreshSkipped and ErrBackendUnavailable only", l.Warnings())
	}
	if h.renews.Load() != 0 || h.signIns.Load() != 0 {
		t.Fatalf("renews=%d signIns=%d, want 0/0", h.renews.Load(), h.signIns.Load())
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
		{"due but inside the margin is not reported", 30 * time.Second, false, false},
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
	held := newHarness(t, newMem(), withRefreshAt)
	seedEnv(t, held.st, session{User: "alice", Token: "cached", Expires: t0.Add(30 * time.Minute)},
		map[string]any{"refresh_retry_at": t0.Add(time.Second)})
	if got := held.provider.Status(t.Context()); !got.Fresh || got.RefreshDue {
		t.Fatalf("Status() during hold-off = %+v, want Fresh and not RefreshDue", got)
	}
}

func TestNewValidatesRefreshConfig(t *testing.T) {
	cases := map[string]func(*lease.Config[session]){
		"refresh at without renew": func(c *lease.Config[session]) { c.RefreshAt = refreshAfterIdle },
		"negative refresh retry": func(c *lease.Config[session]) {
			c.Renew = func(_ context.Context, s session) (session, error) { return s, nil }
			c.RefreshRetry = -time.Second
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := lease.Config[session]{
				Store: newMem(), Key: testKey, LockDir: t.TempDir(),
				Codec:  lease.JSONCodec[session]{},
				SignIn: func(context.Context) (session, error) { return session{}, nil },
			}
			mutate(&cfg)
			if _, err := lease.New(cfg); !errors.Is(err, lease.ErrInvalidConfig) {
				t.Fatalf("New() = %v, want ErrInvalidConfig", err)
			}
		})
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
			// A caller that finds the lock busy keeps the still-valid
			// cached session instead of waiting.
			l, err := p.Acquire(t.Context())
			if err != nil {
				t.Errorf("Acquire() = %v", err)
				return
			}
			tok := l.Session().Token
			keptCache := tok == "cached" && hasWarning(l, lease.ErrLockTimeout)
			if tok != "renewed" && !keptCache {
				t.Errorf("Acquire() token=%q warnings=%v", tok, l.Warnings())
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

// A failed early renewal holds off the next one for RefreshRetry, so an outage
// does not make every Acquire wait on Renew. A success clears the hold-off.
func TestEarlyRefreshBackoff(t *testing.T) {
	cases := []struct {
		name  string
		retry time.Duration // Config.RefreshRetry
		want  time.Duration // effective hold-off
	}{
		{"default", 0, lease.DefaultRefreshRetry},
		{"configured", 5 * time.Minute, 5 * time.Minute},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := newMem()
			h := newHarness(t, st, withRefreshAt, func(c *lease.Config[session]) { c.RefreshRetry = tc.retry })
			h.seed(t, session{User: "alice", Token: "cached", Expires: t0.Add(30 * time.Minute)})
			h.renewErr = errNetwork
			acquire := func(wantRenews int32, wantSource lease.Source) *lease.Lease[session] {
				t.Helper()
				l, err := h.provider.Acquire(t.Context())
				if err != nil {
					t.Fatalf("Acquire() = %v", err)
				}
				if l.Source() != wantSource || h.renews.Load() != wantRenews || h.signIns.Load() != 0 {
					t.Fatalf("at +%v: source=%v renews=%d signIns=%d, want %v/%d/0",
						h.now.Sub(t0), l.Source(), h.renews.Load(), h.signIns.Load(), wantSource, wantRenews)
				}
				return l
			}

			acquire(1, lease.FromCache) // fails, starts the hold-off
			if l := acquire(1, lease.FromCache); len(l.Warnings()) != 0 {
				t.Fatalf("held-off Acquire warned: %v", l.Warnings())
			}
			h.now = t0.Add(tc.want - time.Nanosecond)
			acquire(1, lease.FromCache)
			h.now = t0.Add(tc.want)
			acquire(2, lease.FromCache) // due again; fails again
			if got, want := readEnv(t, st).RefreshRetryAt, h.now.Add(tc.want); !got.Equal(want) {
				t.Fatalf("hold-off not extended: %v, want %v", got, want)
			}
			h.renewErr = nil
			h.now = h.now.Add(tc.want)
			acquire(3, lease.Renewed)
			if got := readEnv(t, st).RefreshRetryAt; !got.IsZero() {
				t.Fatalf("success left refresh_retry_at = %v", got)
			}
		})
	}
}

// Refresh is the deliberate keep-alive: it renews during a hold-off and its
// success clears it. A soft Refresh failure also starts the hold-off.
func TestRefreshAndBackoff(t *testing.T) {
	st := newMem()
	h := newHarness(t, st, withRefreshAt)
	h.seed(t, session{User: "alice", Token: "cached", Expires: t0.Add(55 * time.Minute)})
	h.renewErr = errNetwork
	if _, err := h.provider.Refresh(t.Context()); !errors.Is(err, errNetwork) {
		t.Fatalf("Refresh() = %v", err)
	}
	if got := readEnv(t, st).RefreshRetryAt; !got.Equal(t0.Add(lease.DefaultRefreshRetry)) {
		t.Fatalf("failed Refresh left refresh_retry_at = %v", got)
	}
	h.renewErr = nil
	l, err := h.provider.Refresh(t.Context())
	if err != nil || l.Source() != lease.Renewed || h.renews.Load() != 2 {
		t.Fatalf("Refresh() during hold-off: err=%v renews=%d", err, h.renews.Load())
	}
	if got := readEnv(t, st).RefreshRetryAt; !got.IsZero() {
		t.Fatalf("successful Refresh left refresh_retry_at = %v", got)
	}
}

// Without RefreshAt there is no hold-off to record.
func TestRefreshWithoutRefreshAtRecordsNoHoldOff(t *testing.T) {
	st := newMem()
	h := newHarness(t, st)
	h.seed(t, session{User: "alice", Token: "cached", Expires: t0.Add(time.Hour)})
	h.renewErr = errNetwork
	if _, err := h.provider.Refresh(t.Context()); !errors.Is(err, errNetwork) {
		t.Fatalf("Refresh() = %v", err)
	}
	if got := readEnv(t, st).RefreshRetryAt; !got.IsZero() {
		t.Fatalf("refresh_retry_at = %v, want none", got)
	}
}

// An unreadable store is reported as such, not as a missing session.
func TestRefreshReportsUnavailableStore(t *testing.T) {
	st := newMem()
	h := newHarness(t, st)
	h.seed(t, session{User: "alice", Token: "cached", Expires: t0.Add(time.Hour)})
	st.failGet = errors.New("keychain locked")
	_, err := h.provider.Refresh(t.Context())
	if !errors.Is(err, lease.ErrBackendUnavailable) || errors.Is(err, lease.ErrNoSession) {
		t.Fatalf("Refresh() = %v, want ErrBackendUnavailable and not ErrNoSession", err)
	}
	if h.renews.Load() != 0 {
		t.Fatal("Refresh renewed without reading the entry")
	}
}

// Non-fatal conditions met on the way are joined to Refresh's renew error.
func TestRefreshFailureCarriesWarnings(t *testing.T) {
	st := newMem()
	h := newHarness(t, st)
	h.seed(t, session{User: "alice", Token: "cached", Expires: t0.Add(time.Hour)})
	h.renewErr = errRejected
	st.failDelete = errors.New("disk full")
	_, err := h.provider.Refresh(t.Context())
	for _, want := range []error{lease.ErrRenewFailed, errRejected, lease.ErrBackendUnavailable} {
		if !errors.Is(err, want) {
			t.Errorf("Refresh() = %v, want it to wrap %v", err, want)
		}
	}
}

// Flagging RenewNext keeps the entry's source and save time.
func TestRefreshRenewNextKeepsProvenance(t *testing.T) {
	st := newMem()
	h := newHarness(t, st)
	savedAt := t0.Add(-10 * time.Minute)
	seedEnv(t, st, session{User: "alice", Token: "cached", Expires: t0.Add(time.Hour)},
		map[string]any{"source": "renewed", "saved_at": savedAt})
	h.renewErr = errRenewNow
	if _, err := h.provider.Refresh(t.Context()); !errors.Is(err, errRenewNow) {
		t.Fatalf("Refresh() = %v", err)
	}
	got := h.provider.Status(t.Context())
	if !got.RenewNext || got.Source != lease.Renewed || !got.SavedAt.Equal(savedAt) {
		t.Fatalf("Status() = %+v, want RenewNext, source renewed, saved at %v", got, savedAt)
	}
}

// A session saved by someone else while Renew ran (possible when locking is
// unavailable) is never deleted, flagged or held off by the failure.
func TestRenewFailureLeavesNewerSessionAlone(t *testing.T) {
	cases := []struct {
		name    string
		err     error
		refresh bool // Refresh, else Acquire's early refresh
	}{
		{"refresh discard", errRejected, true},
		{"refresh renew-next", errRenewNow, true},
		{"refresh keep", errNetwork, true},
		{"early refresh keep", errNetwork, false},
		{"early refresh renew-next", errRenewNow, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := newMem()
			newer := session{User: "alice", Token: "newer", Expires: t0.Add(2 * time.Hour)}
			h := newHarness(t, st, withRefreshAt, func(c *lease.Config[session]) {
				c.Renew = func(context.Context, session) (session, error) {
					seedEnv(t, st, newer, nil)
					return session{}, tc.err
				}
			})
			h.seed(t, session{User: "alice", Token: "cached", Expires: t0.Add(30 * time.Minute)})
			var err error
			if tc.refresh {
				_, err = h.provider.Refresh(t.Context())
			} else {
				_, err = h.provider.Acquire(t.Context())
			}
			if tc.refresh != (err != nil) {
				t.Fatalf("call error = %v", err)
			}
			if s, ok := h.stored(t); !ok || s != newer {
				t.Fatalf("stored = %+v, %v; want the newer session", s, ok)
			}
			if env := readEnv(t, st); env.RenewNext || !env.RefreshRetryAt.IsZero() {
				t.Fatalf("newer entry was changed: %+v", env)
			}
		})
	}
}

// A RefreshAt that Renew does not advance would renew on every Acquire; the
// new session carries a warning saying so.
func TestRenewedSessionStillDueWarns(t *testing.T) {
	alwaysDue := func(c *lease.Config[session]) {
		c.RefreshAt = func(session) (time.Time, bool) { return t0.Add(-time.Hour), true }
	}
	h := newHarness(t, newMem(), alwaysDue)
	h.seed(t, session{User: "alice", Token: "cached", Expires: t0.Add(30 * time.Minute)})
	l, err := h.provider.Acquire(t.Context())
	if err != nil || l.Source() != lease.Renewed {
		t.Fatalf("Acquire() source=%v err=%v", l.Source(), err)
	}
	if !hasWarning(l, lease.ErrRefreshStillDue) {
		t.Fatalf("warnings = %v, want ErrRefreshStillDue", l.Warnings())
	}
	r, err := h.provider.Refresh(t.Context())
	if err != nil || !hasWarning(r, lease.ErrRefreshStillDue) {
		t.Fatalf("Refresh() err=%v warnings=%v", err, r.Warnings())
	}
}

// A renewal cut short by the caller cancelling (Ctrl-C) must not hold off
// early renewal for every other call. A timeout does, whether it is Renew's
// own or the caller's deadline expiring: both say the service is slow.
func TestCancelledRenewRecordsNoHoldOff(t *testing.T) {
	cases := []struct {
		name        string
		refresh     bool // Refresh, else Acquire's early refresh
		cancel      bool // Renew cancels the caller's context
		deadline    bool // the caller's deadline expires during Renew
		renewErr    error
		wantHoldOff bool
	}{
		{"early refresh cancelled", false, true, false, context.Canceled, false},
		{"refresh cancelled", true, true, false, context.Canceled, false},
		{"early refresh internal timeout", false, false, false, context.DeadlineExceeded, true},
		{"refresh internal timeout", true, false, false, context.DeadlineExceeded, true},
		{"early refresh caller deadline", false, false, true, context.DeadlineExceeded, true},
		{"refresh caller deadline", true, false, true, context.DeadlineExceeded, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := newMem()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.deadline {
				ctx, cancel = context.WithTimeout(t.Context(), 100*time.Millisecond)
				defer cancel()
			}
			h := newHarness(t, st, withRefreshAt, func(c *lease.Config[session]) {
				c.Renew = func(rctx context.Context, _ session) (session, error) {
					if tc.cancel {
						cancel()
					}
					if tc.deadline {
						<-rctx.Done() // a slow service outlasts the caller's deadline
						return session{}, rctx.Err()
					}
					return session{}, tc.renewErr
				}
			})
			h.seed(t, session{User: "alice", Token: "cached", Expires: t0.Add(30 * time.Minute)})
			if tc.refresh {
				_, _ = h.provider.Refresh(ctx)
			} else {
				_, _ = h.provider.Acquire(ctx)
			}
			if got := !readEnv(t, st).RefreshRetryAt.IsZero(); got != tc.wantHoldOff {
				t.Fatalf("hold-off recorded = %v, want %v", got, tc.wantHoldOff)
			}
		})
	}
}

// A stored hold-off further away than RefreshRetry can only come from a clock
// that stepped back; it must not block early renewal.
func TestHoldOffBeyondRefreshRetryIsIgnored(t *testing.T) {
	cases := []struct {
		name      string
		retryAt   time.Time
		wantHeld  bool
		wantRenew int32
	}{
		{"within RefreshRetry holds off", t0.Add(30 * time.Second), true, 0},
		{"exactly RefreshRetry holds off", t0.Add(lease.DefaultRefreshRetry), true, 0},
		{"beyond RefreshRetry is ignored", t0.Add(2 * time.Hour), false, 1},
		{"in the past is ignored", t0.Add(-time.Second), false, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, newMem(), withRefreshAt)
			seedEnv(t, h.st, session{User: "alice", Token: "cached", Expires: t0.Add(30 * time.Minute)},
				map[string]any{"refresh_retry_at": tc.retryAt})
			st := h.provider.Status(t.Context())
			wantStatus := time.Time{}
			if tc.wantHeld {
				wantStatus = tc.retryAt
			}
			if st.RefreshDue == tc.wantHeld || !st.RefreshRetryAt.Equal(wantStatus) {
				t.Fatalf("Status() = %+v, want RefreshDue=%v RefreshRetryAt=%v", st, !tc.wantHeld, wantStatus)
			}
			if _, err := h.provider.Acquire(t.Context()); err != nil {
				t.Fatal(err)
			}
			if h.renews.Load() != tc.wantRenew {
				t.Fatalf("renews = %d, want %d", h.renews.Load(), tc.wantRenew)
			}
		})
	}
}

// When the session has left the margin, a failed Renew is followed by SignIn;
// if SignIn fails too, the entry must not be flagged or held off.
func TestFallbackSignInFailureLeavesEntryUnchanged(t *testing.T) {
	for _, renewErr := range []error{errNetwork, errRenewNow} {
		t.Run(renewErr.Error(), func(t *testing.T) {
			st := newMem()
			h := newHarness(t, st, withRefreshAt, func(c *lease.Config[session]) {
				c.SignIn = func(context.Context) (session, error) { return session{}, errors.New("portal down") }
			})
			h.renewErr = renewErr
			h.seed(t, session{User: "alice", Token: "cached", Expires: t0.Add(30 * time.Second)})
			if _, err := h.provider.Acquire(t.Context()); err == nil {
				t.Fatal("Acquire() succeeded without a session")
			}
			if env := readEnv(t, st); env.RenewNext || !env.RefreshRetryAt.IsZero() {
				t.Fatalf("entry changed: %+v", env)
			}
			if s, ok := h.stored(t); !ok || s.Token != "cached" {
				t.Fatalf("stored = %+v, %v", s, ok)
			}
		})
	}
}
