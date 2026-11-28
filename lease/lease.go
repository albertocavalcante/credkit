// Package lease persists an authenticated session and reuses it until it
// expires, for any CLI that signs in to a remote service.
//
// A Provider layers three sources in order: the cached session while it stays
// valid for a required margin, then the caller's Renew callback, then the
// caller's SignIn callback. Every new session is saved. The returned Lease
// hands the session to the caller; Finish tells the provider how the session
// fared so a rejected one is discarded and a healthy one is kept.
//
// The package knows nothing about any portal. It is generic over the caller's
// session type S and takes callbacks for encoding, expiry, identity and
// error classification. Storage is any secret.Store: a secret.FileStore is the
// plain default, and wrapping it in a secret.SealedStore opts in to encryption.
//
// Concurrent processes are serialized with an advisory file lock (flock on
// Unix, LockFileEx on Windows) held only while renewing, signing in or
// rewriting the entry, so two CLI invocations never sign in at once and the
// second re-reads what the first saved. The lock is advisory: it protects
// cooperating credkit users, not hostile processes.
//
// Secrets never appear in this package's errors. Decode failures are reported
// as ErrCorruptEntry without the decoder's text. Errors returned by the
// caller's own Renew, SignIn and Classify callbacks pass through untouched, so
// those callbacks must not put secrets in their errors.
package lease

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/albertocavalcante/credkit/secret"
	"github.com/albertocavalcante/credkit/store"
)

var (
	// ErrInvalidConfig is returned by New for a missing or inconsistent field.
	ErrInvalidConfig = errors.New("invalid lease config")
	// ErrCorruptEntry is a warning: the cached entry could not be decoded or
	// opened and was discarded.
	ErrCorruptEntry = errors.New("cached session is corrupt")
	// ErrIdentityMismatch is a warning for a cached session that belongs to
	// another identity, and an error when a new session does.
	ErrIdentityMismatch = errors.New("session identity does not match")
	// ErrBackendUnavailable is a warning: the store could not be read or
	// written, so the call behaved as if there were no cache.
	ErrBackendUnavailable = errors.New("session store unavailable")
	// ErrRenewFailed is a warning: renewal failed and sign-in was used.
	ErrRenewFailed = errors.New("session renewal failed")
)

// Outcome tells Finish what to do with the cached session after a failure.
type Outcome int

const (
	// Keep leaves the entry untouched: maintenance windows, network errors
	// and timeouts say nothing about the session. It is the zero value.
	Keep Outcome = iota
	// Discard deletes the entry: the service rejected the session.
	Discard
	// RenewNext keeps the entry but makes the next Acquire try Renew first,
	// even if the session looks valid. Without a Renew callback it behaves
	// like Discard on the next Acquire.
	RenewNext
)

// Source says where a Lease's session came from.
type Source int

const (
	// FromCache is a stored session that was still valid for the margin.
	FromCache Source = iota
	// Renewed is a stored session refreshed by Renew.
	Renewed
	// SignedIn is a session obtained from SignIn.
	SignedIn
)

func (s Source) String() string {
	switch s {
	case FromCache:
		return "cache"
	case Renewed:
		return "renewed"
	case SignedIn:
		return "signed-in"
	}
	return "unknown"
}

// DefaultLockWait bounds the wait for the advisory lock when Config.LockWait
// is zero.
const DefaultLockWait = 30 * time.Second

// Config wires a Provider. Store, Key, LockDir, Margin, Encode, Decode and
// SignIn are required.
type Config[S any] struct {
	// Store holds the encoded sessions: a secret.FileStore for plain storage
	// or a *secret.SealedStore for encryption at rest.
	Store secret.Store
	// Key names the entry. Use one Key per portal and identity.
	Key secret.Key
	// LockDir holds the advisory lock file. It is created 0700 and must not
	// be inside a git work tree or cloud-synced folder unless
	// AllowUnsafeLocation is set.
	LockDir string
	// AllowUnsafeLocation skips store.CheckSafeLocation for LockDir.
	AllowUnsafeLocation bool
	// Clock returns the current time. Nil means time.Now.
	Clock func() time.Time
	// Margin is how long a cached session must remain valid to be reused. It
	// must not be negative. Zero accepts a session until the instant it expires.
	Margin time.Duration
	// LockWait bounds the wait for the lock. Zero means DefaultLockWait.
	LockWait time.Duration

	// Encode and Decode convert a session to and from bytes. Decode errors
	// mark the entry corrupt; their text is never surfaced.
	Encode func(S) ([]byte, error)
	Decode func([]byte) (S, error)
	// Expiry reports when the session stops being valid. ok=false means the
	// expiry is unknown: the session is reused until Classify discards it. Nil
	// behaves like always unknown.
	Expiry func(S) (expiresAt time.Time, ok bool)
	// Identity names who the session belongs to (a user name, never a
	// secret). When non-nil, it must equal ExpectedIdentity for a cached
	// session to be used, and for any new session to be accepted.
	Identity         func(S) string
	ExpectedIdentity string
	// Renew refreshes a stored session without a full sign-in. Optional.
	Renew func(context.Context, S) (S, error)
	// SignIn obtains a fresh session. Required.
	SignIn func(context.Context) (S, error)
	// Classify maps an error reported to Lease.Finish to an Outcome. Nil
	// means every error is Keep.
	Classify func(error) Outcome
}

// Provider produces Leases from a Config. It is safe for concurrent use.
type Provider[S any] struct {
	cfg      Config[S]
	lockPath string
}

// New validates cfg and returns a Provider.
func New[S any](cfg Config[S]) (*Provider[S], error) {
	switch {
	case cfg.Store == nil:
		return nil, fmt.Errorf("%w: Store is required", ErrInvalidConfig)
	case cfg.Key.Service == "" || cfg.Key.Account == "":
		return nil, fmt.Errorf("%w: Key needs Service and Account", ErrInvalidConfig)
	case cfg.LockDir == "":
		return nil, fmt.Errorf("%w: LockDir is required", ErrInvalidConfig)
	case cfg.Margin < 0:
		return nil, fmt.Errorf("%w: Margin must not be negative", ErrInvalidConfig)
	case cfg.Encode == nil || cfg.Decode == nil:
		return nil, fmt.Errorf("%w: Encode and Decode are required", ErrInvalidConfig)
	case cfg.SignIn == nil:
		return nil, fmt.Errorf("%w: SignIn is required", ErrInvalidConfig)
	}
	if !cfg.AllowUnsafeLocation {
		if err := store.CheckSafeLocation(cfg.LockDir); err != nil {
			return nil, err
		}
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.LockWait <= 0 {
		cfg.LockWait = DefaultLockWait
	}
	digest := sha256.Sum256([]byte(cfg.Key.Service + "\x00" + cfg.Key.Account))
	return &Provider[S]{
		cfg:      cfg,
		lockPath: filepath.Join(cfg.LockDir, hex.EncodeToString(digest[:16])+".lock"),
	}, nil
}

// envelope is the stored form: the caller's bytes plus provider state.
type envelope struct {
	Version   int    `json:"v"`
	RenewNext bool   `json:"renew_next,omitempty"`
	Session   []byte `json:"session"`
}

const envelopeVersion = 1

type entry[S any] struct {
	sess      S
	payload   []byte
	renewNext bool
}

// Acquire returns a Lease holding a usable session. It returns an error only
// when no session can be obtained: SignIn failed, a new session had the wrong
// identity, or the lock could not be taken. Storage problems never fail it;
// they appear in Lease.Warnings.
func (p *Provider[S]) Acquire(ctx context.Context) (*Lease[S], error) {
	var warnings []error
	if e, ok := p.read(ctx, false, &warnings); ok && !e.renewNext && p.fresh(e.sess) {
		return p.lease(e.sess, e.payload, FromCache, warnings), nil
	}

	lock, err := p.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer lock.release()

	// Another process may have saved while this one waited.
	e, ok := p.read(ctx, true, &warnings)
	if ok && !e.renewNext && p.fresh(e.sess) {
		return p.lease(e.sess, e.payload, FromCache, warnings), nil
	}
	if ok && p.cfg.Renew != nil {
		renewed, renewErr := p.cfg.Renew(ctx, e.sess)
		if renewErr == nil && !p.identityOK(renewed) {
			renewErr = ErrIdentityMismatch
		}
		if renewErr == nil {
			payload, encErr := p.cfg.Encode(renewed)
			if encErr == nil {
				p.save(ctx, payload, &warnings)
				return p.lease(renewed, payload, Renewed, warnings), nil
			}
			renewErr = fmt.Errorf("encode renewed session: %w", encErr)
		}
		warnings = append(warnings, fmt.Errorf("%w: %w", ErrRenewFailed, renewErr))
		if p.cfg.Classify != nil && p.cfg.Classify(renewErr) == Discard {
			p.remove(ctx, &warnings)
		}
	}

	sess, err := p.cfg.SignIn(ctx)
	if err != nil {
		return nil, err
	}
	if !p.identityOK(sess) {
		return nil, ErrIdentityMismatch
	}
	payload, err := p.cfg.Encode(sess)
	if err != nil {
		return nil, fmt.Errorf("encode new session: %w", err)
	}
	p.save(ctx, payload, &warnings)
	return p.lease(sess, payload, SignedIn, warnings), nil
}

func (p *Provider[S]) lock(ctx context.Context) (*fileLock, error) {
	f, err := store.OpenAppendSecure(p.lockPath)
	if err != nil {
		return nil, fmt.Errorf("open session lock: %w", err)
	}
	l, err := acquire(ctx, f, p.cfg.LockWait)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lock session: %w", err)
	}
	return l, nil
}

// fresh reports whether sess stays valid for the margin.
func (p *Provider[S]) fresh(sess S) bool {
	if p.cfg.Expiry == nil {
		return true
	}
	expires, ok := p.cfg.Expiry(sess)
	if !ok {
		return true
	}
	return p.cfg.Clock().Add(p.cfg.Margin).Before(expires)
}

func (p *Provider[S]) identityOK(sess S) bool {
	return p.cfg.Identity == nil || p.cfg.Identity(sess) == p.cfg.ExpectedIdentity
}

// read loads and validates the stored entry. Anything unusable is reported as
// a warning and treated as absent; with discard set the entry is also deleted
// (only done under the lock, so a half-seen write is never destroyed).
func (p *Provider[S]) read(ctx context.Context, discard bool, warnings *[]error) (entry[S], bool) {
	var zero entry[S]
	raw, err := p.cfg.Store.Get(ctx, p.cfg.Key)
	switch {
	case err == nil:
	case errors.Is(err, secret.ErrNotFound):
		return zero, false
	case errors.Is(err, secret.ErrSealedCorrupt):
		p.drop(ctx, discard, warnings, ErrCorruptEntry)
		return zero, false
	default:
		*warnings = append(*warnings, fmt.Errorf("%w: read: %w", ErrBackendUnavailable, err))
		return zero, false
	}
	var env envelope
	if json.Unmarshal(raw, &env) != nil || env.Version != envelopeVersion {
		p.drop(ctx, discard, warnings, ErrCorruptEntry)
		return zero, false
	}
	sess, err := p.cfg.Decode(env.Session)
	if err != nil {
		p.drop(ctx, discard, warnings, ErrCorruptEntry)
		return zero, false
	}
	if !p.identityOK(sess) {
		p.drop(ctx, discard, warnings, ErrIdentityMismatch)
		return zero, false
	}
	return entry[S]{sess: sess, payload: env.Session, renewNext: env.RenewNext}, true
}

func (p *Provider[S]) drop(ctx context.Context, discard bool, warnings *[]error, reason error) {
	*warnings = append(*warnings, reason)
	if discard {
		p.remove(ctx, warnings)
	}
}

func (p *Provider[S]) remove(ctx context.Context, warnings *[]error) {
	if err := p.cfg.Store.Delete(ctx, p.cfg.Key); err != nil {
		*warnings = append(*warnings, fmt.Errorf("%w: delete: %w", ErrBackendUnavailable, err))
	}
}

func (p *Provider[S]) save(ctx context.Context, payload []byte, warnings *[]error) {
	if err := p.write(ctx, envelope{Version: envelopeVersion, Session: payload}); err != nil {
		*warnings = append(*warnings, err)
	}
}

func (p *Provider[S]) write(ctx context.Context, env envelope) error {
	raw, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("%w: encode: %w", ErrBackendUnavailable, err)
	}
	if err := p.cfg.Store.Put(ctx, p.cfg.Key, raw); err != nil {
		return fmt.Errorf("%w: write: %w", ErrBackendUnavailable, err)
	}
	return nil
}

func (p *Provider[S]) lease(sess S, payload []byte, src Source, warnings []error) *Lease[S] {
	return &Lease[S]{st: &leaseState[S]{p: p, sess: NewSecret(sess), payload: payload, src: src, warnings: warnings}}
}

// Lease is a session on loan from a Provider. Its fmt, JSON and slog output is
// redacted. Call Finish exactly once when done with the session.
type Lease[S any] struct {
	st *leaseState[S]
}

type leaseState[S any] struct {
	p        *Provider[S]
	sess     Secret[S]
	payload  []byte
	src      Source
	warnings []error
	done     atomic.Bool
	used     atomic.Bool
}

// Session returns the session. Treat it as a secret.
func (l *Lease[S]) Session() S { return l.st.sess.Reveal() }

// Source reports whether the session came from the cache, Renew or SignIn.
func (l *Lease[S]) Source() Source { return l.st.src }

// Warnings lists non-fatal problems met while acquiring: a corrupt entry that
// was discarded, an identity mismatch, a failed renewal, an unavailable store.
// Each wraps one of the package's sentinels. Empty means a clean acquisition.
func (l *Lease[S]) Warnings() []error { return append([]error(nil), l.st.warnings...) }

// Used reports whether Finish was called with a nil error.
func (l *Lease[S]) Used() bool { return l.st.used.Load() }

// Finish records how the session fared. A nil err marks the lease used. A
// non-nil err goes through Config.Classify: Keep changes nothing, Discard
// deletes the stored session, RenewNext makes the next Acquire renew first.
// The stored entry is only changed if it still holds this lease's session, so
// a newer session saved by another process is never destroyed.
//
// The returned error concerns storage (lock timeout, backend failure) and is
// never the err passed in. A second Finish is a no-op.
func (l *Lease[S]) Finish(ctx context.Context, err error) error {
	st := l.st
	if !st.done.CompareAndSwap(false, true) {
		return nil
	}
	if err == nil {
		st.used.Store(true)
		return nil
	}
	outcome := Keep
	if st.p.cfg.Classify != nil {
		outcome = st.p.cfg.Classify(err)
	}
	if outcome != Discard && outcome != RenewNext {
		return nil
	}
	lock, lockErr := st.p.lock(ctx)
	if lockErr != nil {
		return lockErr
	}
	defer lock.release()
	raw, getErr := st.p.cfg.Store.Get(ctx, st.p.cfg.Key)
	if errors.Is(getErr, secret.ErrNotFound) {
		return nil
	}
	if getErr != nil && !errors.Is(getErr, secret.ErrSealedCorrupt) {
		return fmt.Errorf("%w: read: %w", ErrBackendUnavailable, getErr)
	}
	var env envelope
	if getErr == nil && json.Unmarshal(raw, &env) == nil && subtle.ConstantTimeCompare(env.Session, st.payload) != 1 {
		return nil // replaced by a newer session
	}
	if outcome == Discard || getErr != nil || env.Version != envelopeVersion {
		if delErr := st.p.cfg.Store.Delete(ctx, st.p.cfg.Key); delErr != nil {
			return fmt.Errorf("%w: delete: %w", ErrBackendUnavailable, delErr)
		}
		return nil
	}
	env.RenewNext = true
	return st.p.write(ctx, env)
}

// String implements fmt.Stringer without exposing the session.
func (Lease[S]) String() string { return "lease.Lease{" + Redacted + "}" }

// GoString implements fmt.GoStringer without exposing the session.
func (Lease[S]) GoString() string { return "lease.Lease{" + Redacted + "}" }

// Format implements fmt.Formatter for every verb.
func (l Lease[S]) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(l.String())) }

// MarshalJSON redacts instead of encoding the session.
func (Lease[S]) MarshalJSON() ([]byte, error) { return []byte(`"` + Redacted + `"`), nil }

// MarshalText redacts instead of encoding the session.
func (Lease[S]) MarshalText() ([]byte, error) { return []byte(Redacted), nil }
