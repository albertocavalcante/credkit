package lease_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/albertocavalcante/credkit/lease"
	"github.com/albertocavalcante/credkit/secret"
	"github.com/albertocavalcante/credkit/store"
)

// session is a stand-in for a portal session; it uses example.com data only.
type session struct {
	User    string    `json:"user"`
	Token   string    `json:"token"`
	Expires time.Time `json:"expires"`
}

var (
	t0      = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	testKey = secret.Key{Service: "portal.example.com", Account: "alice"}
)

var (
	errRejected = errors.New("rejected by server")
	errNetwork  = errors.New("network down")
	errRenewNow = errors.New("token about to be revoked")
)

func classify(err error, _ session) lease.Outcome {
	switch {
	case errors.Is(err, errRejected):
		return lease.Discard
	case errors.Is(err, errRenewNow):
		return lease.RenewNext
	}
	return lease.Keep
}

// memStore is an in-memory secret.Store that can be broken on demand.
type memStore struct {
	mu               sync.Mutex
	data             map[secret.Key][]byte
	failGet, failPut error
	failDelete       error
	puts, deletes    int
	gets             int
	getErrAt         map[int]error // fails only the nth Get (1-based)
}

func newMem() *memStore { return &memStore{data: map[secret.Key][]byte{}} }

func (m *memStore) Put(ctx context.Context, k secret.Key, v []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failPut != nil {
		return m.failPut
	}
	m.data[k] = bytes.Clone(v)
	m.puts++
	return nil
}

func (m *memStore) Get(ctx context.Context, k secret.Key) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failGet != nil {
		return nil, m.failGet
	}
	m.gets++
	if err := m.getErrAt[m.gets]; err != nil {
		return nil, err
	}
	v, ok := m.data[k]
	if !ok {
		return nil, secret.ErrNotFound
	}
	return bytes.Clone(v), nil
}

func (m *memStore) Delete(ctx context.Context, k secret.Key) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failDelete != nil {
		return m.failDelete
	}
	delete(m.data, k)
	m.deletes++
	return nil
}

// harness counts callbacks around a lease.Provider.
type harness struct {
	st              secret.Store
	signIns, renews atomic.Int32
	now             time.Time
	renewErr        error
	signInUser      string
	signInDelay     time.Duration
	renewUser       string
	provider        *lease.Provider[session]
}

type option func(*lease.Config[session])

func newHarness(t *testing.T, st secret.Store, opts ...option) *harness {
	t.Helper()
	h := &harness{st: st, now: t0, signInUser: "alice", renewUser: "alice"}
	cfg := lease.Config[session]{
		Store:            st,
		Key:              testKey,
		LockDir:          filepath.Join(t.TempDir(), "locks"),
		Clock:            func() time.Time { return h.now },
		Margin:           time.Minute,
		LockWait:         5 * time.Second,
		Codec:            lease.JSONCodec[session]{},
		Expiry:           func(s session) (time.Time, bool) { return s.Expires, !s.Expires.IsZero() },
		Identity:         func(s session) string { return s.User },
		ExpectedIdentity: "alice",
		Renew: func(_ context.Context, old session) (session, error) {
			h.renews.Add(1)
			if h.renewErr != nil {
				return session{}, h.renewErr
			}
			return session{User: h.renewUser, Token: old.Token + "+renewed", Expires: h.now.Add(time.Hour)}, nil
		},
		SignIn: func(context.Context) (session, error) {
			n := h.signIns.Add(1)
			time.Sleep(h.signInDelay)
			return session{User: h.signInUser, Token: fmt.Sprintf("signin-%d", n), Expires: h.now.Add(time.Hour)}, nil
		},
		Classify: classify,
	}
	for _, o := range opts {
		o(&cfg)
	}
	p, err := lease.New(cfg)
	if err != nil {
		t.Fatalf("New() = %v", err)
	}
	h.provider = p
	return h
}

func (h *harness) seed(t *testing.T, s session) {
	t.Helper()
	payload, _ := json.Marshal(s)
	raw, _ := json.Marshal(map[string]any{"v": 1, "session": payload})
	if err := h.st.Put(t.Context(), testKey, raw); err != nil {
		t.Fatal(err)
	}
}

func (h *harness) stored(t *testing.T) (session, bool) {
	t.Helper()
	raw, err := h.st.Get(t.Context(), testKey)
	if errors.Is(err, secret.ErrNotFound) {
		return session{}, false
	}
	if err != nil {
		t.Fatal(err)
	}
	var env struct {
		Session []byte `json:"session"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	var s session
	if err := json.Unmarshal(env.Session, &s); err != nil {
		t.Fatal(err)
	}
	return s, true
}

func TestAcquireOrder(t *testing.T) {
	valid := session{User: "alice", Token: "cached", Expires: t0.Add(time.Hour)}
	cases := []struct {
		name         string
		seed         *session
		renewErr     error
		renewUser    string
		wantSource   lease.Source
		wantToken    string
		wantSignIns  int32
		wantRenews   int32
		wantWarnings []error
	}{
		{name: "empty cache signs in", wantSource: lease.SignedIn, wantToken: "signin-1", wantSignIns: 1},
		{name: "cached valid skips sign-in", seed: &valid, wantSource: lease.FromCache, wantToken: "cached"},
		{
			name: "inside margin renews once",
			seed: &session{User: "alice", Token: "cached", Expires: t0.Add(30 * time.Second)}, wantSource: lease.Renewed,
			wantToken: "cached+renewed", wantRenews: 1,
		},
		{
			name: "expired renews", seed: &session{User: "alice", Token: "cached", Expires: t0.Add(-time.Hour)},
			wantSource: lease.Renewed, wantToken: "cached+renewed", wantRenews: 1,
		},
		{
			name: "renew failure falls back to sign-in",
			seed: &session{User: "alice", Token: "cached", Expires: t0.Add(time.Second)}, renewErr: errNetwork,
			wantSource: lease.SignedIn, wantToken: "signin-1", wantSignIns: 1, wantRenews: 1,
			wantWarnings: []error{lease.ErrRenewFailed},
		},
		{
			name: "renew returning another identity falls back to sign-in",
			seed: &session{User: "alice", Token: "cached", Expires: t0.Add(time.Second)}, renewUser: "mallory",
			wantSource: lease.SignedIn, wantToken: "signin-1", wantSignIns: 1, wantRenews: 1,
			wantWarnings: []error{lease.ErrRenewFailed, lease.ErrIdentityMismatch},
		},
		{
			name: "identity mismatch discards and signs in",
			seed: &session{User: "bob", Token: "bobs", Expires: t0.Add(time.Hour)}, wantSource: lease.SignedIn,
			wantToken: "signin-1", wantSignIns: 1, wantWarnings: []error{lease.ErrIdentityMismatch},
		},
		{
			name: "unknown expiry is reused",
			seed: &session{User: "alice", Token: "cached"}, wantSource: lease.FromCache, wantToken: "cached",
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
			if tc.seed != nil {
				h.seed(t, *tc.seed)
			}
			l, err := h.provider.Acquire(t.Context())
			if err != nil {
				t.Fatalf("Acquire() = %v", err)
			}
			if l.Source() != tc.wantSource || l.Session().Token != tc.wantToken {
				t.Fatalf("got %v/%q, want %v/%q", l.Source(), l.Session().Token, tc.wantSource, tc.wantToken)
			}
			if h.signIns.Load() != tc.wantSignIns || h.renews.Load() != tc.wantRenews {
				t.Fatalf("signIns=%d renews=%d, want %d/%d", h.signIns.Load(), h.renews.Load(), tc.wantSignIns, tc.wantRenews)
			}
			for _, w := range tc.wantWarnings {
				if !hasWarning(l, w) {
					t.Errorf("missing warning %v in %v", w, l.Warnings())
				}
			}
			if len(tc.wantWarnings) == 0 && len(l.Warnings()) != 0 {
				t.Errorf("unexpected warnings %v", l.Warnings())
			}
			// Every new session is saved.
			saved, ok := h.stored(t)
			if !ok || saved.Token != tc.wantToken {
				t.Fatalf("stored = %+v, %v; want token %q", saved, ok, tc.wantToken)
			}
		})
	}
}

func hasWarning[S any](l *lease.Lease[S], target error) bool {
	for _, w := range l.Warnings() {
		if errors.Is(w, target) {
			return true
		}
	}
	return false
}

func TestSignInErrorsReachCaller(t *testing.T) {
	boom := errors.New("portal down")
	h := newHarness(t, newMem(), func(c *lease.Config[session]) {
		c.SignIn = func(context.Context) (session, error) { return session{}, boom }
	})
	if _, err := h.provider.Acquire(t.Context()); !errors.Is(err, boom) {
		t.Fatalf("Acquire() = %v, want %v", err, boom)
	}
	wrong := newHarness(t, newMem())
	wrong.signInUser = "bob"
	if _, err := wrong.provider.Acquire(t.Context()); !errors.Is(err, lease.ErrIdentityMismatch) {
		t.Fatalf("Acquire() with wrong identity = %v", err)
	}
	if _, ok := wrong.stored(t); ok {
		t.Fatal("a session for the wrong identity was saved")
	}
}

func TestCorruptEntriesAreDiscarded(t *testing.T) {
	cases := map[string]string{
		"not json":      "garbage",
		"wrong version": `{"v":9,"session":"e30="}`,
		"bad session":   `{"v":1,"session":"bm90LWpzb24="}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			st := newMem()
			h := newHarness(t, st)
			_ = st.Put(t.Context(), testKey, []byte(raw))
			l, err := h.provider.Acquire(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if !hasWarning(l, lease.ErrCorruptEntry) || l.Source() != lease.SignedIn {
				t.Fatalf("source=%v warnings=%v", l.Source(), l.Warnings())
			}
			if s, ok := h.stored(t); !ok || s.Token != "signin-1" {
				t.Fatalf("corrupt entry not replaced: %+v", s)
			}
		})
	}
}

func TestBrokenBackendBehavesAsNoCache(t *testing.T) {
	st := newMem()
	st.failGet = errors.New("keychain locked")
	st.failPut = errors.New("keychain locked")
	h := newHarness(t, st)
	l, err := h.provider.Acquire(t.Context())
	if err != nil {
		t.Fatalf("Acquire() = %v", err)
	}
	if l.Source() != lease.SignedIn || !hasWarning(l, lease.ErrBackendUnavailable) {
		t.Fatalf("source=%v warnings=%v", l.Source(), l.Warnings())
	}
	st.failDelete = errors.New("keychain locked")
	if err := l.Finish(t.Context(), errRejected); !errors.Is(err, lease.ErrBackendUnavailable) {
		t.Fatalf("Finish() on a broken backend = %v, want ErrBackendUnavailable", err)
	}
	// A storage failure leaves Finish retryable.
	st.failGet, st.failDelete = nil, nil
	if err := l.Finish(t.Context(), errRejected); err != nil {
		t.Fatalf("retried Finish() = %v", err)
	}
}

func TestFinishOutcomes(t *testing.T) {
	cases := []struct {
		name        string
		err         error
		wantStored  bool
		wantUsed    bool
		wantRenewed bool // next Acquire renews although the session looks valid
	}{
		{"success", nil, true, true, false},
		{"keep: network error", errNetwork, true, false, false},
		{"keep: unclassified", errors.New("something else"), true, false, false},
		{"discard", errRejected, false, false, false},
		{"discard wraps", fmt.Errorf("call: %w", errRejected), false, false, false},
		{"renew next", errRenewNow, true, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, newMem())
			l, err := h.provider.Acquire(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if err := l.Finish(t.Context(), tc.err); err != nil {
				t.Fatalf("Finish() = %v", err)
			}
			if l.Used() != tc.wantUsed {
				t.Errorf("Used() = %v", l.Used())
			}
			if _, ok := h.stored(t); ok != tc.wantStored {
				t.Fatalf("stored = %v, want %v", ok, tc.wantStored)
			}
			next, err := h.provider.Acquire(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if got := next.Source() == lease.Renewed; got != tc.wantRenewed {
				t.Errorf("next source = %v, renewed = %v want %v", next.Source(), got, tc.wantRenewed)
			}
			before, hadBefore := h.stored(t)
			if err := l.Finish(t.Context(), errRejected); err != nil {
				t.Fatalf("second Finish() = %v", err)
			}
			// A repeated Finish is a no-op: it must not delete a newer session.
			if after, ok := h.stored(t); ok != hadBefore || after != before {
				t.Fatalf("second Finish changed the store: %+v -> %+v", before, after)
			}
		})
	}
}

func TestFinishLeavesNewerSessionAlone(t *testing.T) {
	st := newMem()
	h := newHarness(t, st)
	old, err := h.provider.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	h.seed(t, session{User: "alice", Token: "newer", Expires: t0.Add(2 * time.Hour)})
	if err := old.Finish(t.Context(), errRejected); err != nil {
		t.Fatal(err)
	}
	if s, ok := h.stored(t); !ok || s.Token != "newer" {
		t.Fatalf("newer session destroyed: %+v %v", s, ok)
	}
}

func TestRenewNextWithoutRenewSignsInAgain(t *testing.T) {
	h := newHarness(t, newMem(), func(c *lease.Config[session]) { c.Renew = nil })
	l, err := h.provider.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Finish(t.Context(), errRenewNow); err != nil {
		t.Fatal(err)
	}
	next, err := h.provider.Acquire(t.Context())
	if err != nil || next.Source() != lease.SignedIn || h.signIns.Load() != 2 {
		t.Fatalf("source=%v signIns=%d err=%v", next.Source(), h.signIns.Load(), err)
	}
}

func TestConcurrentGoroutinesSignInOnce(t *testing.T) {
	dir := t.TempDir()
	var signIns atomic.Int32
	build := func() *lease.Provider[session] {
		p, err := lease.New(lease.Config[session]{
			Store:   secret.FileStore{Dir: filepath.Join(dir, "sessions")},
			Key:     testKey,
			LockDir: filepath.Join(dir, "locks"),
			Margin:  time.Minute,
			Codec:   lease.JSONCodec[session]{},
			Expiry:  func(s session) (time.Time, bool) { return s.Expires, true },
			SignIn: func(context.Context) (session, error) {
				signIns.Add(1)
				time.Sleep(150 * time.Millisecond)
				return session{User: "alice", Token: "t", Expires: time.Now().Add(time.Hour)}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l, err := build().Acquire(t.Context())
			if err != nil || l.Session().Token != "t" {
				t.Errorf("Acquire() = %v", err)
			}
		}()
	}
	wg.Wait()
	if got := signIns.Load(); got != 1 {
		t.Fatalf("SignIn ran %d times, want 1", got)
	}
}

const helperEnv = "CREDKIT_LEASE_HELPER_DIR"

func TestConcurrentProcessesSignInOnce(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "signins"), 0o700); err != nil {
		t.Fatal(err)
	}
	var cmds []*exec.Cmd
	for range 4 {
		cmd := exec.Command(os.Args[0], "-test.run=^TestLeaseHelperProcess$")
		cmd.Env = append(os.Environ(), helperEnv+"="+dir)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		cmds = append(cmds, cmd)
		t.Cleanup(func() {
			if t.Failed() {
				t.Log(out.String())
			}
		})
	}
	for _, cmd := range cmds {
		if err := cmd.Wait(); err != nil {
			t.Fatalf("helper failed: %v", err)
		}
	}
	entries, err := os.ReadDir(filepath.Join(dir, "signins"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("SignIn ran in %d processes, want 1", len(entries))
	}
}

// TestLeaseHelperProcess is the subprocess body for the test above; it does
// nothing in a normal run.
func TestLeaseHelperProcess(t *testing.T) {
	dir := os.Getenv(helperEnv)
	if dir == "" {
		return
	}
	p, err := lease.New(lease.Config[session]{
		Store:   secret.FileStore{Dir: filepath.Join(dir, "sessions")},
		Key:     testKey,
		LockDir: filepath.Join(dir, "locks"),
		Margin:  time.Minute,
		Codec:   lease.JSONCodec[session]{},
		Expiry:  func(s session) (time.Time, bool) { return s.Expires, true },
		SignIn: func(context.Context) (session, error) {
			name := filepath.Join(dir, "signins", fmt.Sprint(os.Getpid()))
			if err := os.WriteFile(name, nil, 0o600); err != nil {
				return session{}, err
			}
			time.Sleep(400 * time.Millisecond)
			return session{User: "alice", Token: "t", Expires: time.Now().Add(time.Hour)}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestSharedLockDirTimesOut(t *testing.T) {
	st := newMem()
	shared := filepath.Join(t.TempDir(), "locks")
	started, release := make(chan struct{}), make(chan struct{})
	first := newHarness(t, st, func(c *lease.Config[session]) {
		c.LockDir = shared
		c.SignIn = func(context.Context) (session, error) {
			close(started)
			<-release
			return session{User: "alice", Token: "t", Expires: t0.Add(time.Hour)}, nil
		}
	})
	done := make(chan error, 1)
	go func() { _, err := first.provider.Acquire(t.Context()); done <- err }()
	<-started
	second := newHarness(t, st, func(c *lease.Config[session]) {
		c.LockDir = shared
		c.LockWait = 100 * time.Millisecond
	})
	_, err := second.provider.Acquire(t.Context())
	close(release)
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if !errors.Is(err, lease.ErrLockTimeout) {
		t.Fatalf("Acquire() = %v, want ErrLockTimeout", err)
	}
}

func TestPlainFileStoreAndOptInSealed(t *testing.T) {
	const token = "super-secret-token-value"
	cases := []struct {
		name      string
		sealed    bool
		wantPlain bool
	}{
		{"plain FileStore is the default", false, true},
		{"sealed store hides the token at rest", true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			var st secret.Store = secret.FileStore{Dir: filepath.Join(dir, "sessions")}
			if tc.sealed {
				st = &secret.SealedStore{Blobs: st, Keys: secret.FileStore{Dir: filepath.Join(dir, "keys")}, KeyService: "mycli.example.com"}
			}
			h := newHarness(t, st, func(c *lease.Config[session]) {
				c.SignIn = func(context.Context) (session, error) {
					return session{User: "alice", Token: token, Expires: t0.Add(time.Hour)}, nil
				}
			})
			if _, err := h.provider.Acquire(t.Context()); err != nil {
				t.Fatal(err)
			}
			again, err := h.provider.Acquire(t.Context())
			if err != nil || again.Source() != lease.FromCache || again.Session().Token != token {
				t.Fatalf("second Acquire = %v, %v", again, err)
			}
			var onDisk bool
			_ = filepath.WalkDir(filepath.Join(dir, "sessions"), func(p string, d os.DirEntry, _ error) error {
				if d != nil && !d.IsDir() {
					b, _ := os.ReadFile(p)
					onDisk = onDisk || readableToken(b, token)
					if info, _ := d.Info(); info.Mode().Perm() != 0o600 && os.PathSeparator == '/' {
						t.Errorf("%s mode = %v", p, info.Mode().Perm())
					}
				}
				return nil
			})
			if onDisk != tc.wantPlain {
				t.Fatalf("token on disk = %v, want %v", onDisk, tc.wantPlain)
			}
		})
	}
}

func TestSealedCorruptEntryIsDiscarded(t *testing.T) {
	dir := t.TempDir()
	blobs := secret.FileStore{Dir: filepath.Join(dir, "sessions")}
	sealed := &secret.SealedStore{Blobs: blobs, Keys: secret.FileStore{Dir: filepath.Join(dir, "keys")}, KeyService: "mycli.example.com"}
	h := newHarness(t, sealed)
	if _, err := h.provider.Acquire(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Overwrite the blob with bytes that are not a valid envelope.
	if err := blobs.Put(t.Context(), testKey, []byte("tampered")); err != nil {
		t.Fatal(err)
	}
	l, err := h.provider.Acquire(t.Context())
	if err != nil || l.Source() != lease.SignedIn || !hasWarning(l, lease.ErrCorruptEntry) {
		t.Fatalf("source=%v warnings=%v err=%v", l.Source(), l.Warnings(), err)
	}
}

func TestRedaction(t *testing.T) {
	const token = "hunter2-token"
	h := newHarness(t, newMem(), func(c *lease.Config[session]) {
		c.SignIn = func(context.Context) (session, error) {
			return session{User: "alice", Token: token, Expires: t0.Add(time.Hour)}, nil
		}
	})
	l, err := h.provider.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	wrapped := lease.NewSecret(l.Session())
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("x", "lease", l, "secret", wrapped)
	outputs := []string{
		fmt.Sprint(l), fmt.Sprintf("%v %+v %#v %s %q %d", l, l, l, l, l, l),
		fmt.Sprintf("%v %+v %#v %s %q", *l, *l, *l, *l, *l),
		fmt.Sprintf("%v %+v %#v %s", wrapped, wrapped, wrapped, wrapped),
		fmt.Sprintf("%v", []any{l, wrapped}), fmt.Sprintf("%+v", struct{ S lease.Secret[session] }{wrapped}),
		logs.String(),
	}
	for _, kind := range []any{l, wrapped} {
		b, err := json.Marshal(kind)
		if err != nil {
			t.Fatal(err)
		}
		outputs = append(outputs, string(b))
	}
	for _, out := range outputs {
		if strings.Contains(out, token) {
			t.Errorf("secret leaked in %q", out)
		}
	}
	if !strings.Contains(fmt.Sprint(l), lease.Redacted) {
		t.Errorf("String() = %q", fmt.Sprint(l))
	}
	if wrapped.Reveal().Token != token {
		t.Fatal("Reveal() lost the value")
	}
}

// fmt cannot call Format on an unexported field and prints its raw contents, so
// the wrappers must not keep the session where that walk can reach it.
func TestRedactionInUnexportedFields(t *testing.T) {
	const token = "hunter2-token"
	want := session{User: "alice", Token: token, Expires: t0.Add(time.Hour)}
	h := newHarness(t, newMem(), func(c *lease.Config[session]) {
		c.SignIn = func(context.Context) (session, error) { return want, nil }
	})
	l, err := h.provider.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	type client struct {
		sess  lease.Secret[session]
		byPtr *lease.Secret[session]
		lease lease.Lease[session]
	}
	wrapped := lease.NewSecret(want)
	c := client{sess: wrapped, byPtr: &wrapped, lease: *l}
	// The session and its encoded form, as text, decimal bytes and hex.
	raw := []byte(token)
	leaks := []string{
		token, strings.Trim(fmt.Sprintf("%d", raw), "[]"), fmt.Sprintf("%x", raw), fmt.Sprintf("%X", raw),
		base64.StdEncoding.EncodeToString([]byte(`{"user":"alice"`))[:12],
		strings.Trim(fmt.Sprintf("%d", []byte(`"alice"`)), "[]"),
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x", "%X", "%t", "%f", "%p"} {
		for _, value := range []any{c, &c, []any{c}, struct{ inner client }{c}} {
			out := fmt.Sprintf(verb, value)
			for _, leak := range leaks {
				if strings.Contains(out, leak) {
					t.Errorf("%s of %T leaks %q in %q", verb, value, leak, out)
				}
			}
		}
	}
	if got := c.sess.Reveal(); got != want {
		t.Errorf("Reveal() = %+v", got.User)
	}
	var zero lease.Secret[session]
	if got := zero.Reveal(); got != (session{}) {
		t.Error("zero Secret must reveal the zero value")
	}
}

func TestErrorsNeverContainSession(t *testing.T) {
	const token = "decoder-visible-token"
	st := newMem()
	h := newHarness(t, st, func(c *lease.Config[session]) {
		c.Codec = leakyCodec{}
	})
	h.seed(t, session{User: "alice", Token: token, Expires: t0.Add(time.Hour)})
	l, err := h.provider.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range l.Warnings() {
		if strings.Contains(w.Error(), token) {
			t.Fatalf("warning leaks the session: %v", w)
		}
	}
}

func TestUnsafeLocationRefusedUnlessAllowed(t *testing.T) {
	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	base := lease.Config[session]{
		Store:   newMem(),
		Key:     testKey,
		LockDir: filepath.Join(repo, "locks"),
		Codec:   lease.JSONCodec[session]{},
		SignIn:  func(context.Context) (session, error) { return session{User: "alice"}, nil },
	}
	if _, err := lease.New(base); !errors.Is(err, store.ErrUnsafeLocation) {
		t.Fatalf("New() in git work tree = %v, want ErrUnsafeLocation", err)
	}
	base.AllowUnsafeLocation = true
	p, err := lease.New(base)
	if err != nil {
		t.Fatalf("New() with opt-out = %v", err)
	}
	if _, err := p.Acquire(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestNewValidatesConfig(t *testing.T) {
	good := func() lease.Config[session] {
		return lease.Config[session]{
			Store: newMem(), Key: testKey, LockDir: t.TempDir(),
			Codec:  lease.JSONCodec[session]{},
			SignIn: func(context.Context) (session, error) { return session{}, nil },
		}
	}
	cases := map[string]func(*lease.Config[session]){
		"no store":    func(c *lease.Config[session]) { c.Store = nil },
		"no key":      func(c *lease.Config[session]) { c.Key = secret.Key{} },
		"no lock dir": func(c *lease.Config[session]) { c.LockDir = "" },
		"margin":      func(c *lease.Config[session]) { c.Margin = -1 },
		"no codec":    func(c *lease.Config[session]) { c.Codec = nil },
		"bad key":     func(c *lease.Config[session]) { c.Key = secret.Key{Service: "a\nb", Account: "x"} },
		"identity without expected": func(c *lease.Config[session]) {
			c.Identity = func(session) string { return "" }
		},
		"expected without identity": func(c *lease.Config[session]) { c.ExpectedIdentity = "alice" },
		"no sign-in":                func(c *lease.Config[session]) { c.SignIn = nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := good()
			mutate(&cfg)
			if _, err := lease.New(cfg); !errors.Is(err, lease.ErrInvalidConfig) {
				t.Fatalf("New() = %v, want ErrInvalidConfig", err)
			}
		})
	}
	if _, err := lease.New(good()); err != nil {
		t.Fatalf("New(good) = %v", err)
	}
}

// readableToken reports whether b is a provider envelope whose session bytes
// contain token, i.e. whether the value is recoverable without any key.
func readableToken(b []byte, token string) bool {
	var env struct {
		Session []byte `json:"session"`
	}
	return json.Unmarshal(b, &env) == nil && bytes.Contains(env.Session, []byte(token))
}

// leakyCodec fails decoding with an error that quotes the input, as a sloppy
// caller codec might.
type leakyCodec struct{ lease.JSONCodec[session] }

func (leakyCodec) Decode(b []byte) (session, error) { return session{}, fmt.Errorf("bad %s", b) }

func TestFreshnessMarginBoundary(t *testing.T) {
	cases := []struct {
		name      string
		remaining time.Duration
		wantCache bool
	}{
		{"one ns past the margin is reused", time.Minute + time.Nanosecond, true},
		{"exactly the margin is renewed", time.Minute, false},
		{"one ns short of the margin is renewed", time.Minute - time.Nanosecond, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, newMem())
			h.seed(t, session{User: "alice", Token: "cached", Expires: t0.Add(tc.remaining)})
			l, err := h.provider.Acquire(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if got := l.Source() == lease.FromCache; got != tc.wantCache {
				t.Fatalf("source = %v, want cache=%v", l.Source(), tc.wantCache)
			}
		})
	}
}

func TestShortLivedSessionWarns(t *testing.T) {
	h := newHarness(t, newMem(), func(c *lease.Config[session]) { c.Margin = 2 * time.Hour })
	l, err := h.provider.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !hasWarning(l, lease.ErrShortLived) {
		t.Fatalf("warnings = %v, want ErrShortLived", l.Warnings())
	}
}

func TestWarningsAreNotDuplicated(t *testing.T) {
	st := newMem()
	st.failGet, st.failPut = errors.New("down"), errors.New("down")
	h := newHarness(t, st)
	l, err := h.provider.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if n := len(l.Warnings()); n != 2 { // one failed read, one failed write
		t.Fatalf("warnings = %d (%v), want 2", n, l.Warnings())
	}
}

func TestFinishSurvivesCancelledContext(t *testing.T) {
	h := newHarness(t, newMem())
	l, err := h.provider.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // the CLI was interrupted
	if err := l.Finish(ctx, errRejected); err != nil {
		t.Fatalf("Finish() = %v", err)
	}
	if _, ok := h.stored(t); ok {
		t.Fatal("Discard was lost to a cancelled context")
	}
}

func TestFinishRetryableAfterLockTimeout(t *testing.T) {
	st := newMem()
	shared := filepath.Join(t.TempDir(), "locks")
	h := newHarness(t, st, func(c *lease.Config[session]) { c.LockDir = shared; c.LockWait = 100 * time.Millisecond })
	l, err := h.provider.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// Another process holds the lock (mid sign-in).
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
	go func() { _, err := holder.provider.AcquireFresh(t.Context()); done <- err }()
	<-started
	if err := l.Finish(t.Context(), errRejected); !errors.Is(err, lease.ErrLockTimeout) {
		t.Fatalf("Finish() = %v, want ErrLockTimeout", err)
	}
	if _, ok := h.stored(t); !ok {
		t.Fatal("entry vanished without the lock")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := l.Finish(t.Context(), errRejected); err != nil {
		t.Fatalf("retried Finish() = %v", err)
	}
	if _, ok := h.stored(t); ok {
		t.Fatal("retried Finish did not discard")
	}
}

func TestFinishAfterRenewedLease(t *testing.T) {
	h := newHarness(t, newMem())
	h.seed(t, session{User: "alice", Token: "cached", Expires: t0.Add(time.Second)})
	l, err := h.provider.Acquire(t.Context())
	if err != nil || l.Source() != lease.Renewed {
		t.Fatalf("source = %v, err = %v", l.Source(), err)
	}
	if err := l.Finish(t.Context(), errRejected); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.stored(t); ok {
		t.Fatal("renewed session was not discarded")
	}
}

func TestFailedSaveNeverTouchesOlderEntry(t *testing.T) {
	st := newMem()
	h := newHarness(t, st)
	old := session{User: "alice", Token: "old", Expires: t0.Add(time.Second)}
	h.seed(t, old)
	st.failPut = errors.New("disk full")
	l, err := h.provider.Acquire(t.Context()) // renews, cannot save
	if err != nil || l.Source() != lease.Renewed || !hasWarning(l, lease.ErrBackendUnavailable) {
		t.Fatalf("source=%v err=%v warnings=%v", l.Source(), err, l.Warnings())
	}
	st.failPut = nil
	if err := l.Finish(t.Context(), errRejected); err != nil {
		t.Fatal(err)
	}
	if got, ok := h.stored(t); !ok || got.Token != "old" {
		t.Fatalf("older entry changed by an unsaved lease: %+v %v", got, ok)
	}
}

func TestClassifySeesTheSession(t *testing.T) {
	var seen []string
	h := newHarness(t, newMem(), func(c *lease.Config[session]) {
		c.Classify = func(err error, s session) lease.Outcome {
			seen = append(seen, s.Token)
			if errors.Is(err, errRejected) && s.Expires.After(t0) {
				return lease.RenewNext // rejected before expiry
			}
			return lease.Discard
		}
	})
	h.renewErr = errRejected
	h.seed(t, session{User: "alice", Token: "cached", Expires: t0.Add(time.Second)})
	l, err := h.provider.Acquire(t.Context()) // renew fails, classified with the cached session
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Finish(t.Context(), errRejected); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 || seen[0] != "cached" || seen[1] != "signin-1" {
		t.Fatalf("Classify saw %v, want [cached signin-1]", seen)
	}
}

func TestStatusIsReadOnlyAndSecretFree(t *testing.T) {
	st := newMem()
	h := newHarness(t, st)
	if got := h.provider.Status(t.Context()); got.Present {
		t.Fatalf("Status() on empty cache = %+v", got)
	}
	l, err := h.provider.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_ = l
	got := h.provider.Status(t.Context())
	if !got.Present || got.Source != lease.SignedIn || got.Identity != "alice" || !got.HasExpiry ||
		!got.Expires.Equal(t0.Add(time.Hour)) || !got.Fresh || got.SavedAt.IsZero() {
		t.Fatalf("Status() = %+v", got)
	}
	if h.signIns.Load() != 1 || h.renews.Load() != 0 {
		t.Fatal("Status triggered a sign-in or renewal")
	}
	if strings.Contains(fmt.Sprintf("%+v", got), "signin-1") {
		t.Fatal("Status exposes the session")
	}
	h.now = t0.Add(59*time.Minute + 30*time.Second) // inside the margin
	if got := h.provider.Status(t.Context()); !got.Present || got.Fresh {
		t.Fatalf("Status() near expiry = %+v", got)
	}
	_ = st.Put(t.Context(), testKey, []byte("garbage"))
	bad := h.provider.Status(t.Context())
	if bad.Present || len(bad.Warnings) == 0 {
		t.Fatalf("Status() on corrupt entry = %+v", bad)
	}
	if _, ok := st.data[testKey]; !ok {
		t.Fatal("Status deleted the corrupt entry")
	}
}

func TestForgetAndAcquireFresh(t *testing.T) {
	h := newHarness(t, newMem())
	if _, err := h.provider.Acquire(t.Context()); err != nil {
		t.Fatal(err)
	}
	fresh, err := h.provider.AcquireFresh(t.Context())
	if err != nil || fresh.Source() != lease.SignedIn || h.signIns.Load() != 2 {
		t.Fatalf("AcquireFresh: source=%v signIns=%d err=%v", fresh.Source(), h.signIns.Load(), err)
	}
	if s, _ := h.stored(t); s.Token != "signin-2" {
		t.Fatalf("stored token = %q, want signin-2", s.Token)
	}
	if err := h.provider.Forget(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.stored(t); ok {
		t.Fatal("Forget left the entry")
	}
	if err := h.provider.Forget(t.Context()); err != nil {
		t.Fatalf("Forget() not idempotent: %v", err)
	}
}

func TestCancellationWhileWaitingForLock(t *testing.T) {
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
	for name, wait := range map[string]time.Duration{"bounded": 30 * time.Second, "unbounded": -1} {
		waiter := newHarness(t, newMem(), func(c *lease.Config[session]) { c.LockDir = shared; c.LockWait = wait })
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		_, err := waiter.provider.Acquire(ctx)
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("%s wait: Acquire() = %v, want context deadline", name, err)
		}
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestUnsafeStoreLocationRefusedUnlessAllowed(t *testing.T) {
	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	locks := filepath.Join(t.TempDir(), "locks")
	mk := func(st secret.Store, allow bool) error {
		_, err := lease.New(lease.Config[session]{
			Store: st, Key: testKey, LockDir: locks, Codec: lease.JSONCodec[session]{},
			SignIn:              func(context.Context) (session, error) { return session{}, nil },
			AllowUnsafeLocation: allow,
		})
		return err
	}
	plain := secret.FileStore{Dir: filepath.Join(repo, "sessions")}
	sealed := &secret.SealedStore{Blobs: plain, Keys: newMem(), KeyService: "mycli.example.com"}
	for name, st := range map[string]secret.Store{"file store": plain, "sealed store": sealed} {
		if err := mk(st, false); !errors.Is(err, store.ErrUnsafeLocation) {
			t.Fatalf("%s in a work tree: New() = %v, want ErrUnsafeLocation", name, err)
		}
		if err := mk(st, true); err != nil {
			t.Fatalf("%s with opt-out: New() = %v", name, err)
		}
	}
	if err := mk(secret.FileStore{Dir: filepath.Join(t.TempDir(), "ok")}, false); err != nil {
		t.Fatalf("safe store refused: %v", err)
	}
}

func TestUnsafeKeyStoreLocationRefused(t *testing.T) {
	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	sealed := &secret.SealedStore{
		Blobs:      secret.FileStore{Dir: filepath.Join(t.TempDir(), "blobs")},
		Keys:       secret.FileStore{Dir: filepath.Join(repo, "keys")},
		KeyService: "mycli.example.com",
	}
	cfg := lease.Config[session]{
		Store: sealed, Key: testKey, LockDir: filepath.Join(t.TempDir(), "locks"), Codec: lease.JSONCodec[session]{},
		SignIn: func(context.Context) (session, error) { return session{}, nil },
	}
	if _, err := lease.New(cfg); !errors.Is(err, store.ErrUnsafeLocation) {
		t.Fatalf("New() = %v, want ErrUnsafeLocation for the data key directory", err)
	}
	cfg.AllowUnsafeLocation = true
	if _, err := lease.New(cfg); err != nil {
		t.Fatalf("New() with opt-out = %v", err)
	}
}

// A long LockWait (for interactive sign-in) must not make a canceled Finish
// hang: the detached cleanup has its own bound.
func TestFinishCleanupBoundedSeparatelyFromLockWait(t *testing.T) {
	shared := filepath.Join(t.TempDir(), "locks")
	h := newHarness(t, newMem(), func(c *lease.Config[session]) {
		c.LockDir = shared
		c.LockWait = time.Hour
		c.CleanupWait = 150 * time.Millisecond
	})
	l, err := h.provider.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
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
	go func() { _, err := holder.provider.AcquireFresh(t.Context()); done <- err }()
	<-started
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	begin := time.Now()
	// The cleanup deadline, not the hour-long LockWait, ends the wait.
	if err := l.Finish(ctx, errRejected); !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, lease.ErrLockTimeout) {
		t.Fatalf("Finish() = %v, want a timeout", err)
	}
	if took := time.Since(begin); took > 10*time.Second {
		t.Fatalf("Finish took %v, want it bounded by CleanupWait", took)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
