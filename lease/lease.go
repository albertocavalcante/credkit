// Package lease persists an authenticated session and reuses it until it
// expires, for any CLI that signs in to a remote service.
//
// A Provider layers three sources in order: the cached session while it stays
// valid for a required margin, then the caller's Renew callback, then the
// caller's SignIn callback. Every new session is saved. The returned Lease
// hands the session to the caller; Finish tells the provider how the session
// fared so a rejected one is discarded and a healthy one is kept.
//
// Some services also expire a session on the server after a period of
// inactivity, well before its stated expiry. Config.RefreshAt lets Acquire
// renew such a session early, while it is still valid, and falls back to the
// cached session if that renewal fails. Provider.Refresh renews the stored
// session on demand and never signs in, so it can serve as a keep-alive.
// "Refresh" in these names is renewal: both call the Renew callback, and their
// failures are reported with ErrRenewFailed.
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
// cooperating credkit users, not hostile processes. Where locking is
// unsupported (an unsupported platform, some network filesystems) the provider
// runs without it and reports ErrLockUnavailable as a warning.
//
// Keep the session store and lock under a state or cache directory (see
// store.XDGStateDir), not the config directory: sessions are regenerable.
// Interactive sign-in (SSO, MFA) can outlast the default 30 second LockWait of
// a second invocation; set a larger LockWait, or a negative one to wait until
// the context ends.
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
	"sync"
	"sync/atomic"
	"time"

	"github.com/albertocavalcante/credkit/oauth"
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
	// ErrRenewFailed is a warning when renewal failed and Acquire fell back to
	// the still-valid cached session or to sign-in. Refresh returns it as an
	// error, wrapping the cause.
	ErrRenewFailed = errors.New("session renewal failed")
	// ErrNoSession is returned by Refresh when there is no usable stored
	// session to renew: none was saved, or it was corrupt or for another
	// identity. A store that cannot be read yields ErrBackendUnavailable
	// instead.
	ErrNoSession = errors.New("no stored session")
	// ErrRefreshStillDue is a warning: Config.RefreshAt says a session just
	// obtained from Renew or SignIn is already due for an early renewal, so
	// RefreshAt is probably not derived from data that Renew updates.
	ErrRefreshStillDue = errors.New("new session is already due for refresh")
	// ErrRefreshSkipped is a warning: an early renewal was due but Acquire did
	// not call Renew, because the lock was busy or could not be opened, or the
	// store could not be re-read under it. It wraps that cause, and Acquire
	// returned the still-valid cached session.
	ErrRefreshSkipped = errors.New("early session refresh skipped")
	// ErrLockUnavailable is a warning: advisory locking is unsupported here, so
	// the call ran without cross-process exclusion.
	ErrLockUnavailable = errors.New("session lock unavailable")
	// ErrShortLived is a warning: a new session is already inside the
	// validity margin, so it will not be reused. The margin is at least as long
	// as the session lifetime.
	ErrShortLived = errors.New("session is shorter-lived than the margin")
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

// DefaultCleanupWait bounds the detached cleanup of Finish and Forget when
// Config.CleanupWait is zero and LockWait is longer or unbounded. A shorter
// LockWait bounds it instead. It also bounds the save of a new session once its
// context ends, whatever LockWait is.
const DefaultCleanupWait = 10 * time.Second

// DefaultRefreshRetry is how long Acquire waits after a failed early renewal
// before trying again, when Config.RefreshRetry is zero.
const DefaultRefreshRetry = time.Minute

// Codec converts a session to and from bytes. Decode errors mark the entry
// corrupt; their text is never surfaced.
type Codec[S any] interface {
	Encode(S) ([]byte, error)
	Decode([]byte) (S, error)
}

// JSONCodec is a Codec that uses encoding/json.
type JSONCodec[S any] struct{}

// Encode marshals s as JSON.
func (JSONCodec[S]) Encode(s S) ([]byte, error) { return json.Marshal(s) }

// Decode unmarshals JSON into a new S. When S is an oauth.Token or a pointer
// to one, an empty object is refused: releases that could not marshal a Token
// saved one. A session that merely contains a Token is not checked, so call
// Forget or AcquireFresh for one saved by those releases.
func (JSONCodec[S]) Decode(b []byte) (S, error) {
	var s S
	if string(b) == "{}" {
		switch any(s).(type) {
		case oauth.Token, *oauth.Token:
			return s, errEmptySession
		}
	}
	err := json.Unmarshal(b, &s)
	return s, err
}

var errEmptySession = errors.New("empty session")

// Config wires a Provider. Store, Key, LockDir, Margin, Codec and SignIn are
// required.
type Config[S any] struct {
	// Store holds the encoded sessions: a secret.FileStore for plain storage
	// or a *secret.SealedStore for encryption at rest. A store that reports a
	// directory (secret.Locator, or every directory of a secret.MultiLocator
	// such as a SealedStore's blobs and data keys) is checked like LockDir.
	Store secret.Store
	// Key names the entry. Use one Key per portal and identity. It follows
	// the same rules as every secret.Store key.
	Key secret.Key
	// LockDir holds the advisory lock file. It is created 0700. Put it, and
	// the session store, under a state or cache directory.
	LockDir string
	// AllowUnsafeLocation skips store.CheckSafeLocation for LockDir and the
	// Store location. CLIs can expose it as an end-user override.
	AllowUnsafeLocation bool
	// Clock returns the current time. Nil means time.Now.
	Clock func() time.Time
	// Margin is how long a session must remain valid to be reused, whether
	// cached or freshly obtained. It must not be negative. Zero accepts a
	// session until the instant it expires. A margin at least as long as the
	// session lifetime defeats caching; Acquire warns with ErrShortLived.
	Margin time.Duration
	// LockWait bounds the wait for the lock. Zero means DefaultLockWait; a
	// negative value waits until the context ends.
	LockWait time.Duration
	// CleanupWait bounds the storage cleanup of Finish and Forget, which keeps
	// running after its context is canceled (so Ctrl-C still records a
	// Discard). Zero means the smaller of LockWait and DefaultCleanupWait, so a
	// long LockWait for interactive sign-in does not make a canceled Finish
	// hang; a negative value is treated like zero. It also bounds how long the
	// save of a renewed or signed-in session continues once its context ends;
	// there zero means DefaultCleanupWait, whatever LockWait is.
	CleanupWait time.Duration

	// Codec encodes and decodes sessions.
	Codec Codec[S]
	// Expiry reports when the session stops being valid. ok=false means the
	// expiry is unknown: the session is reused until Classify discards it. Nil
	// behaves like always unknown.
	Expiry func(S) (expiresAt time.Time, ok bool)
	// Identity names who the session belongs to (a user name, never a
	// secret) and must be set together with ExpectedIdentity. A cached
	// session with another identity is discarded; a new one is rejected.
	Identity         func(S) string
	ExpectedIdentity string
	// Renew refreshes a stored session without a full sign-in. Optional.
	Renew func(context.Context, S) (S, error)
	// RefreshAt reports when a cached session should be renewed early, before
	// it leaves the margin: for example a session whose server-side context
	// ends after a period of inactivity. Once ok is true and the clock reaches
	// refreshAt, Acquire tries Renew once under the lock. If Renew fails and
	// Classify does not say Discard, Acquire returns the still-valid cached
	// session (with an ErrRenewFailed warning) instead of signing in, and does
	// not try again for RefreshRetry. If the lock is held by another process or
	// cannot be opened, or the store cannot be re-read, Acquire does not wait
	// or fail: it returns the cached session with an ErrRefreshSkipped warning
	// wrapping the cause. Derive refreshAt from data
	// that Renew updates, or every Acquire renews (Acquire warns with
	// ErrRefreshStillDue). Optional; requires Renew. Nil never renews early.
	RefreshAt func(S) (refreshAt time.Time, ok bool)
	// RefreshRetry is how long Acquire holds off early renewal after one
	// failed, so a service outage does not make every call wait on Renew.
	// Refresh ignores it, and a successful renewal clears it. A failure after
	// the caller canceled its context (Ctrl-C) records no hold-off; one after
	// the caller's deadline expired does. A stored hold-off further away than
	// RefreshRetry (the clock stepped back) counts as expired, so use the same
	// value in every process that shares a Key. Zero means
	// DefaultRefreshRetry; it must not be negative.
	//
	// Keep it well below the server's idle timeout minus the lead RefreshAt
	// gives: with a 30 minute idle timeout and RefreshAt 10 minutes after the
	// last activity, renewal has 20 minutes left, so a RefreshRetry close to
	// that lets one transient failure lose the session.
	RefreshRetry time.Duration
	// SignIn obtains a fresh session. Required.
	SignIn func(context.Context) (S, error)
	// Classify maps an error to an Outcome given the session it concerns. It
	// is called by Lease.Finish with the leased session, and for Renew errors
	// with the cached session being renewed (Discard deletes it). A caller can
	// thereby tell a 401 before expiry (Discard) from one after (RenewNext).
	// Nil means every error is Keep.
	Classify func(error, S) Outcome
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
	case cfg.LockDir == "":
		return nil, fmt.Errorf("%w: LockDir is required", ErrInvalidConfig)
	case cfg.Margin < 0:
		return nil, fmt.Errorf("%w: Margin must not be negative", ErrInvalidConfig)
	case cfg.Codec == nil:
		return nil, fmt.Errorf("%w: Codec is required", ErrInvalidConfig)
	case cfg.SignIn == nil:
		return nil, fmt.Errorf("%w: SignIn is required", ErrInvalidConfig)
	case cfg.Identity != nil && cfg.ExpectedIdentity == "":
		return nil, fmt.Errorf("%w: Identity requires ExpectedIdentity", ErrInvalidConfig)
	case cfg.Identity == nil && cfg.ExpectedIdentity != "":
		return nil, fmt.Errorf("%w: ExpectedIdentity requires Identity", ErrInvalidConfig)
	case cfg.RefreshAt != nil && cfg.Renew == nil:
		return nil, fmt.Errorf("%w: RefreshAt requires Renew", ErrInvalidConfig)
	case cfg.RefreshRetry < 0:
		return nil, fmt.Errorf("%w: RefreshRetry must not be negative", ErrInvalidConfig)
	}
	if err := secret.ValidateKey(cfg.Key); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	if !cfg.AllowUnsafeLocation {
		if err := store.CheckSafeLocation(cfg.LockDir); err != nil {
			return nil, err
		}
		for _, dir := range storeLocations(cfg.Store) {
			if err := store.CheckSafeLocation(dir); err != nil {
				return nil, err
			}
		}
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.LockWait == 0 {
		cfg.LockWait = DefaultLockWait
	}
	if cfg.RefreshRetry == 0 {
		cfg.RefreshRetry = DefaultRefreshRetry
	}
	digest := sha256.Sum256([]byte(cfg.Key.Service + "\x00" + cfg.Key.Account))
	return &Provider[S]{
		cfg:      cfg,
		lockPath: filepath.Join(cfg.LockDir, hex.EncodeToString(digest[:16])+".lock"),
	}, nil
}

// storeLocations lists the directories st keeps secrets in: every one a
// secret.MultiLocator reports, else the single secret.Locator location.
func storeLocations(st secret.Store) []string {
	if m, ok := st.(secret.MultiLocator); ok {
		var dirs []string
		for _, dir := range m.Locations() {
			if dir != "" {
				dirs = append(dirs, dir)
			}
		}
		return dirs
	}
	if l, ok := st.(secret.Locator); ok && l.Location() != "" {
		return []string{l.Location()}
	}
	return nil
}

// envelope is the stored form: the caller's bytes plus provider state.
type envelope struct {
	Version   int       `json:"v"`
	RenewNext bool      `json:"renew_next,omitempty"`
	Source    string    `json:"source,omitempty"`
	SavedAt   time.Time `json:"saved_at,omitzero"`
	// RefreshRetryAt holds off early renewal after a failed one. Older
	// binaries ignore it.
	RefreshRetryAt time.Time `json:"refresh_retry_at,omitzero"`
	Session        []byte    `json:"session"`
}

// envelopeVersion is the only stored format this release understands. A
// binary that reads a newer version treats it as corrupt and replaces it, so
// do not run older binaries against a cache a newer one has written.
const envelopeVersion = 1

type entry[S any] struct {
	sess           S
	payload        []byte
	renewNext      bool
	source         Source
	savedAt        time.Time
	refreshRetryAt time.Time
}

// Acquire returns a Lease holding a usable session: the cached one while it
// stays valid for the margin, else a renewed one, else a new sign-in. When
// Config.RefreshAt says a cached session that is still valid is due, Acquire
// first tries to renew it and keeps the cached one if that fails (unless
// Classify says Discard), if the lock is busy, or if the store cannot be
// re-read. It returns an error only when no session can be
// obtained: SignIn failed, a new session had the wrong identity, the lock could
// not be taken, or a sign-in was needed but ctx had already ended. Storage
// problems never fail it; they appear in Lease.Warnings.
func (p *Provider[S]) Acquire(ctx context.Context) (*Lease[S], error) {
	return p.acquire(ctx, false)
}

// AcquireFresh ignores the cache and Renew and always signs in, replacing the
// stored session. Use it for an explicit "log in again" command.
func (p *Provider[S]) AcquireFresh(ctx context.Context) (*Lease[S], error) {
	return p.acquire(ctx, true)
}

func (p *Provider[S]) acquire(ctx context.Context, force bool) (*Lease[S], error) {
	var warnings []error
	// due is a valid cached session whose early refresh is due. It is the
	// answer whenever that refresh cannot be attempted or fails softly.
	var due *entry[S]
	if !force {
		// Unlocked fast path. Its warnings are dropped: the locked read below
		// repeats the same read and reports them once.
		var scratch []error
		if e, ok := p.read(ctx, false, &scratch); ok && !e.renewNext && p.fresh(e.sess) {
			if !p.refreshDue(e) {
				return p.lease(e.sess, e.payload, FromCache, nil), nil
			}
			due = &e
		}
	}
	// skipped serves the due session when Renew cannot be attempted.
	skipped := func(cause error) *Lease[S] {
		return p.lease(due.sess, due.payload, FromCache, append(warnings, fmt.Errorf("%w: %w", ErrRefreshSkipped, cause)))
	}

	// With a valid session in hand, do not queue behind another process that
	// is renewing or signing in: try the lock once. Any lock error, not only a
	// busy lock, serves the cached session.
	wait := p.cfg.LockWait
	if due != nil {
		wait = 0
	}
	lock, err := p.lockFor(ctx, wait, &warnings)
	if err != nil {
		if due != nil {
			return skipped(err), nil
		}
		return nil, err
	}
	defer lock.release()

	if !force {
		// Another process may have saved while this one waited.
		e, ok, readErr := p.load(ctx, true, &warnings)
		if readErr != nil {
			if due != nil {
				return skipped(readErr), nil
			}
			warnings = append(warnings, readErr)
		}
		if ok && !e.renewNext && p.fresh(e.sess) {
			if !p.refreshDue(e) {
				return p.lease(e.sess, e.payload, FromCache, warnings), nil
			}
			// Early refresh: renew while the session is still valid. On
			// failure keep using it unless Classify discarded it.
			l, outcome, renewErr := p.renew(ctx, e, renewEarly, &warnings)
			if renewErr == nil {
				return l, nil
			}
			warnings = append(warnings, renewErr)
			if outcome != Discard {
				return p.lease(e.sess, e.payload, FromCache, warnings), nil
			}
		} else if ok && p.cfg.Renew != nil {
			l, _, renewErr := p.renew(ctx, e, renewFallback, &warnings)
			if renewErr == nil {
				return l, nil
			}
			warnings = append(warnings, renewErr)
		}
	}

	// A canceled read looks like an unavailable store, and SignIn may open a
	// browser before it looks at ctx.
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	sess, err := p.cfg.SignIn(ctx)
	if err != nil {
		return nil, err
	}
	if !p.identityOK(sess) {
		return nil, ErrIdentityMismatch
	}
	payload, err := p.cfg.Codec.Encode(sess)
	if err != nil {
		return nil, fmt.Errorf("encode new session: %w", err)
	}
	p.save(ctx, payload, SignedIn, &warnings)
	p.warnNew(sess, &warnings)
	return p.lease(sess, payload, SignedIn, warnings), nil
}

// Refresh renews the stored session now, whatever its freshness and any
// RefreshRetry hold-off, and saves the result. It never signs in, so a CLI or
// daemon can call it as a keep-alive for a session whose server-side context
// expires when idle. Calling Finish on the returned Lease is optional unless
// the caller uses the session and wants to report a failure.
//
// It returns ErrNoSession when there is no usable stored session; a corrupt
// entry or one for another identity is deleted, as Acquire would, and the
// returned error also wraps ErrCorruptEntry or ErrIdentityMismatch. When the
// store cannot be read, the error wraps ErrBackendUnavailable instead. When
// Renew fails, the error wraps both ErrRenewFailed and Renew's error, and
// Classify decides what happens to the stored session: Keep leaves it, Discard
// deletes it, and RenewNext flags it so the next Acquire renews before reusing
// it; with RefreshAt set, Acquire also holds off early renewal for
// RefreshRetry. The stored entry is only changed if it still holds the session
// that failed. It returns an ErrInvalidConfig error when Config.Renew is nil.
// Other non-fatal conditions (an unavailable store or lock) appear in
// Lease.Warnings on success and are joined to the error on failure.
func (p *Provider[S]) Refresh(ctx context.Context) (*Lease[S], error) {
	if p.cfg.Renew == nil {
		return nil, fmt.Errorf("%w: Refresh requires Renew", ErrInvalidConfig)
	}
	var warnings []error
	lock, err := p.lock(ctx, &warnings)
	if err != nil {
		return nil, err
	}
	defer lock.release()

	e, ok, readErr := p.load(ctx, true, &warnings)
	if readErr != nil {
		return nil, joinErr(readErr, warnings)
	}
	if !ok {
		return nil, joinErr(ErrNoSession, warnings)
	}
	l, _, err := p.renew(ctx, e, renewExplicit, &warnings)
	if err != nil {
		return nil, joinErr(err, warnings)
	}
	return l, nil
}

// joinErr returns err, joined with any warnings so errors.Is finds them too.
func joinErr(err error, warnings []error) error {
	if len(warnings) == 0 {
		return err
	}
	return errors.Join(append([]error{err}, warnings...)...)
}

// renewMode says why renew runs, which decides what a failure records.
type renewMode int

const (
	// renewFallback: the session left the margin and the caller signs in on
	// failure, so only Discard changes the entry.
	renewFallback renewMode = iota
	// renewEarly: Acquire's early refresh. A soft failure starts the
	// RefreshRetry hold-off.
	renewEarly
	// renewExplicit: Refresh. RenewNext flags the entry, and with RefreshAt
	// set a soft failure starts the hold-off.
	renewExplicit
)

// renew calls Renew on the stored entry e and saves the result, returning a
// Renewed Lease. On failure it returns an error wrapping ErrRenewFailed and the
// cause, applies Classify to the stored session as mode allows, and returns
// that Outcome. Storage problems are recorded in warnings. Call it under the
// lock.
func (p *Provider[S]) renew(ctx context.Context, e entry[S], mode renewMode, warnings *[]error) (*Lease[S], Outcome, error) {
	renewed, renewErr := p.cfg.Renew(ctx, e.sess)
	if renewErr == nil && !p.identityOK(renewed) {
		renewErr = ErrIdentityMismatch
	}
	if renewErr == nil {
		payload, encErr := p.cfg.Codec.Encode(renewed)
		if encErr == nil {
			p.save(ctx, payload, Renewed, warnings)
			p.warnNew(renewed, warnings)
			return p.lease(renewed, payload, Renewed, *warnings), Keep, nil
		}
		renewErr = fmt.Errorf("encode renewed session: %w", encErr)
	}
	outcome := p.classify(renewErr, e.sess)
	p.recordRenewFailure(ctx, e, outcome, mode, warnings)
	return nil, outcome, fmt.Errorf("%w: %w", ErrRenewFailed, renewErr)
}

// recordRenewFailure updates the stored entry after Renew failed on e:
// Discard deletes it; otherwise it may be flagged RenewNext or given a retry
// hold-off. The entry is only touched while it still holds e's session (a
// newer one saved meanwhile, possible without a lock, is left alone). Like
// Finish, the write is not canceled with ctx but bounded by CleanupWait.
func (p *Provider[S]) recordRenewFailure(ctx context.Context, e entry[S], outcome Outcome, mode renewMode, warnings *[]error) {
	var mutate func(*envelope)
	switch {
	case outcome == Discard:
	case mode == renewFallback:
		return
	default:
		flag := mode == renewExplicit && outcome == RenewNext
		// A renewal cut short by the caller canceling (Ctrl-C) says nothing
		// about the service, so it must not hold off other calls. A caller
		// deadline that expired does: the service was slow.
		holdOff := p.cfg.RefreshAt != nil && !errors.Is(ctx.Err(), context.Canceled)
		if !flag && !holdOff {
			return
		}
		retryAt := p.cfg.Clock().Add(p.cfg.RefreshRetry).UTC()
		mutate = func(env *envelope) {
			if flag {
				env.RenewNext = true
			}
			if holdOff {
				env.RefreshRetryAt = retryAt
			}
		}
	}
	cctx, cancel := p.cleanupContext(ctx)
	defer cancel()
	if err := p.rewriteIfCurrent(cctx, e.payload, mutate); err != nil {
		*warnings = append(*warnings, err)
	}
}

// rewriteIfCurrent changes the stored entry only while it still holds payload:
// a nil mutate deletes it, otherwise mutate edits the stored envelope (keeping
// its source and save time) before it is written back. An entry that cannot be
// read as an envelope of this version is deleted; a missing entry or a newer
// session is left alone. Call it under the lock where locking is available.
func (p *Provider[S]) rewriteIfCurrent(ctx context.Context, payload []byte, mutate func(*envelope)) error {
	raw, getErr := p.cfg.Store.Get(ctx, p.cfg.Key)
	if errors.Is(getErr, secret.ErrNotFound) {
		return nil
	}
	if getErr != nil && !errors.Is(getErr, secret.ErrSealedCorrupt) {
		return fmt.Errorf("%w: read: %w", ErrBackendUnavailable, getErr)
	}
	var env envelope
	if getErr == nil && json.Unmarshal(raw, &env) == nil && subtle.ConstantTimeCompare(env.Session, payload) != 1 {
		return nil // replaced by a newer session, or ours was never saved
	}
	if mutate == nil || getErr != nil || env.Version != envelopeVersion {
		if delErr := p.cfg.Store.Delete(ctx, p.cfg.Key); delErr != nil {
			return fmt.Errorf("%w: delete: %w", ErrBackendUnavailable, delErr)
		}
		return nil
	}
	mutate(&env)
	return p.write(ctx, env)
}

func (p *Provider[S]) classify(err error, sess S) Outcome {
	if p.cfg.Classify == nil {
		return Keep
	}
	return p.cfg.Classify(err, sess)
}

// lock takes the advisory lock. Where locking is unsupported it returns a nil
// lock and records ErrLockUnavailable, so callers proceed unserialized. A nil
// *fileLock is safe to release.
func (p *Provider[S]) lock(ctx context.Context, warnings *[]error) (*fileLock, error) {
	return p.lockFor(ctx, p.cfg.LockWait, warnings)
}

// lockFor is lock with an explicit wait; zero tries once.
func (p *Provider[S]) lockFor(ctx context.Context, wait time.Duration, warnings *[]error) (*fileLock, error) {
	f, err := store.OpenLockSecure(p.lockPath)
	if err != nil {
		return nil, fmt.Errorf("open session lock: %w", err)
	}
	l, err := acquire(ctx, f, wait)
	if errors.Is(err, errLockUnsupported) {
		_ = f.Close()
		if warnings != nil {
			*warnings = append(*warnings, ErrLockUnavailable)
		}
		return nil, nil
	}
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lock session: %w", err)
	}
	return l, nil
}

// fresh reports whether sess stays valid for the margin. The comparison is
// strict: a session expiring exactly Margin from now is not fresh.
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

// refreshDue reports whether Acquire should renew e early now: RefreshAt has
// been reached and no retry hold-off is pending.
func (p *Provider[S]) refreshDue(e entry[S]) bool {
	_, held := p.holdOff(e)
	return p.refreshReached(e.sess) && !held
}

// holdOff returns e's pending retry hold-off. One further away than
// RefreshRetry can only come from a clock that stepped back, and is ignored.
func (p *Provider[S]) holdOff(e entry[S]) (time.Time, bool) {
	now := p.cfg.Clock()
	if !now.Before(e.refreshRetryAt) || e.refreshRetryAt.After(now.Add(p.cfg.RefreshRetry)) {
		return time.Time{}, false
	}
	return e.refreshRetryAt, true
}

// refreshReached reports whether Config.RefreshAt asks for an early renewal of
// sess now. The comparison is inclusive: a session due exactly now is due.
func (p *Provider[S]) refreshReached(sess S) bool {
	if p.cfg.RefreshAt == nil {
		return false
	}
	at, ok := p.cfg.RefreshAt(sess)
	return ok && !p.cfg.Clock().Before(at)
}

// warnNew records warnings about a session just obtained from Renew or SignIn.
func (p *Provider[S]) warnNew(sess S, warnings *[]error) {
	if !p.fresh(sess) {
		*warnings = append(*warnings, ErrShortLived)
	}
	if p.refreshReached(sess) {
		*warnings = append(*warnings, ErrRefreshStillDue)
	}
}

func (p *Provider[S]) identityOK(sess S) bool {
	return p.cfg.Identity == nil || p.cfg.Identity(sess) == p.cfg.ExpectedIdentity
}

// read loads and validates the stored entry. Anything unusable is reported as
// a warning and treated as absent; with discard set the entry is also deleted
// (only done under the lock, so a half-seen write is never destroyed).
func (p *Provider[S]) read(ctx context.Context, discard bool, warnings *[]error) (entry[S], bool) {
	e, ok, readErr := p.load(ctx, discard, warnings)
	if readErr != nil {
		*warnings = append(*warnings, readErr)
	}
	return e, ok
}

// load is read that returns a store read failure (wrapping
// ErrBackendUnavailable) instead of recording it as a warning.
func (p *Provider[S]) load(ctx context.Context, discard bool, warnings *[]error) (entry[S], bool, error) {
	var zero entry[S]
	raw, err := p.cfg.Store.Get(ctx, p.cfg.Key)
	switch {
	case err == nil:
	case errors.Is(err, secret.ErrNotFound):
		return zero, false, nil
	case errors.Is(err, secret.ErrSealedCorrupt):
		p.drop(ctx, discard, warnings, ErrCorruptEntry)
		return zero, false, nil
	default:
		return zero, false, fmt.Errorf("%w: read: %w", ErrBackendUnavailable, err)
	}
	var env envelope
	if json.Unmarshal(raw, &env) != nil || env.Version != envelopeVersion {
		p.drop(ctx, discard, warnings, ErrCorruptEntry)
		return zero, false, nil
	}
	sess, err := p.cfg.Codec.Decode(env.Session)
	if err != nil {
		p.drop(ctx, discard, warnings, ErrCorruptEntry)
		return zero, false, nil
	}
	if !p.identityOK(sess) {
		p.drop(ctx, discard, warnings, ErrIdentityMismatch)
		return zero, false, nil
	}
	src := SignedIn
	if env.Source == Renewed.String() {
		src = Renewed
	}
	return entry[S]{
		sess: sess, payload: env.Session, renewNext: env.RenewNext, source: src,
		savedAt: env.SavedAt, refreshRetryAt: env.RefreshRetryAt,
	}, true, nil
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

func (p *Provider[S]) save(ctx context.Context, payload []byte, src Source, warnings *[]error) {
	env := envelope{Version: envelopeVersion, Source: src.String(), SavedAt: p.cfg.Clock().UTC(), Session: payload}
	sctx, cancel := p.saveContext(ctx)
	defer cancel()
	if err := p.write(sctx, env); err != nil {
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
	return &Lease[S]{st: &leaseState[S]{p: p, sess: NewSecret(sess), payload: NewSecret(payload), src: src, warnings: warnings}}
}

// cleanupContext detaches storage cleanup from cancellation, so an interrupted
// CLI still records a Discard, but bounds it by CleanupWait.
func (p *Provider[S]) cleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	wait := p.cfg.CleanupWait
	if wait <= 0 {
		wait = DefaultCleanupWait
		if p.cfg.LockWait > 0 && p.cfg.LockWait < wait {
			wait = p.cfg.LockWait
		}
	}
	return context.WithTimeout(context.WithoutCancel(ctx), wait)
}

// saveContext carries ctx's values to the write of a new session, which must
// outlive a cancellation: Renew has already spent the old refresh token. The
// write is not bounded while ctx is live (a keychain may be asking the user to
// unlock it), and has CleanupWait, or DefaultCleanupWait, once ctx ends.
func (p *Provider[S]) saveContext(ctx context.Context) (context.Context, context.CancelFunc) {
	grace := p.cfg.CleanupWait
	if grace <= 0 {
		grace = DefaultCleanupWait
	}
	detached, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, func() {
		select {
		case <-time.After(grace):
			cancel()
		case <-detached.Done():
		}
	})
	return detached, func() {
		stop()
		cancel()
	}
}

// Status describes the cached session without any secret.
type Status struct {
	// Present reports a usable entry: it decoded and matches the identity.
	Present bool
	// Source is how the stored session was obtained: SignedIn or Renewed.
	Source Source
	// SavedAt is when the entry was stored.
	SavedAt time.Time
	// Identity is the session's Identity, when configured.
	Identity string
	// Expires is the session expiry; HasExpiry is false when unknown.
	Expires   time.Time
	HasExpiry bool
	// Fresh reports whether the session is valid for the margin and not
	// flagged RenewNext, so Acquire reuses it without a sign-in. When
	// RefreshDue is also set, Acquire first tries an early renewal.
	Fresh     bool
	RenewNext bool
	// RefreshDue reports that Acquire would try an early renewal now: the
	// session is Fresh, Config.RefreshAt has been reached and no RefreshRetry
	// hold-off is pending. It is never set without Fresh.
	RefreshDue bool
	// RefreshRetryAt is when a pending RefreshRetry hold-off ends; zero when
	// none is pending.
	RefreshRetryAt time.Time
	// Warnings lists unreadable-entry conditions, as Lease.Warnings does.
	Warnings []error
}

// Status reports on the cached session. It never calls Renew or SignIn, takes
// no lock, deletes nothing and never returns the session itself, so it is safe
// for an `auth status` command.
func (p *Provider[S]) Status(ctx context.Context) Status {
	var st Status
	e, ok := p.read(ctx, false, &st.Warnings)
	if !ok {
		return st
	}
	st.Present, st.Source, st.SavedAt, st.RenewNext = true, e.source, e.savedAt, e.renewNext
	if p.cfg.Identity != nil {
		st.Identity = p.cfg.Identity(e.sess)
	}
	if p.cfg.Expiry != nil {
		st.Expires, st.HasExpiry = p.cfg.Expiry(e.sess)
	}
	st.Fresh = !e.renewNext && p.fresh(e.sess)
	st.RefreshDue = st.Fresh && p.refreshDue(e)
	st.RefreshRetryAt, _ = p.holdOff(e)
	return st
}

// Forget deletes the cached session under the lock, for a logout command. It
// is idempotent. The cleanup is not canceled by ctx once started, and is
// bounded by Config.CleanupWait. Where locking is unavailable it deletes
// without the lock and says nothing; use ForgetWithWarnings to learn that.
func (p *Provider[S]) Forget(ctx context.Context) error {
	_, err := p.ForgetWithWarnings(ctx)
	return err
}

// ForgetWithWarnings is Forget that also returns the non-fatal conditions met:
// ErrLockUnavailable when the delete ran without cross-process exclusion.
func (p *Provider[S]) ForgetWithWarnings(ctx context.Context) ([]error, error) {
	cctx, cancel := p.cleanupContext(ctx)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var warnings []error
	lock, err := p.lock(cctx, &warnings)
	if err != nil {
		return nil, err
	}
	defer lock.release()
	if err := p.cfg.Store.Delete(cctx, p.cfg.Key); err != nil {
		return warnings, fmt.Errorf("%w: delete: %w", ErrBackendUnavailable, err)
	}
	return warnings, nil
}

// Lease is a session on loan from a Provider. Its fmt, JSON and slog output is
// redacted. Call Finish exactly once when done with the session.
type Lease[S any] struct {
	st *leaseState[S]
}

type leaseState[S any] struct {
	p        *Provider[S]
	sess     Secret[S]
	payload  Secret[[]byte] // the encoded session
	src      Source
	mu       sync.Mutex // guards warnings
	warnings []error
	done     atomic.Bool
	used     atomic.Bool
}

// Session returns the session. Treat it as a secret.
func (l *Lease[S]) Session() S { return l.st.sess.Reveal() }

// Source reports whether the session came from the cache, Renew or SignIn.
func (l *Lease[S]) Source() Source { return l.st.src }

// Warnings lists non-fatal problems met while acquiring: a corrupt entry that
// was discarded, an identity mismatch, a failed renewal, an unavailable store
// or lock. Each wraps one of the package's sentinels. Empty means a clean
// acquisition. A Finish that had to run without the lock appends
// ErrLockUnavailable.
func (l *Lease[S]) Warnings() []error {
	l.st.mu.Lock()
	defer l.st.mu.Unlock()
	return append([]error(nil), l.st.warnings...)
}

// Used reports whether Finish was called with a nil error.
func (l *Lease[S]) Used() bool { return l.st.used.Load() }

// Finish records how the session fared. A nil err marks the lease used. A
// non-nil err goes through Config.Classify with the leased session: Keep
// changes nothing, Discard deletes the stored session, RenewNext makes the
// next Acquire renew first. The stored entry is only changed if it still holds
// this lease's session, so a newer session saved by another process is never
// destroyed, and a lease whose save failed never touches the older entry.
//
// Storage work is not canceled with ctx (so Ctrl-C does not lose a Discard)
// but is bounded by Config.CleanupWait. The returned error concerns storage (lock
// timeout, backend failure) and is never the err passed in; after such an
// error Finish may be called again. After success, further calls are no-ops.
func (l *Lease[S]) Finish(ctx context.Context, err error) error {
	st := l.st
	if !st.done.CompareAndSwap(false, true) {
		return nil
	}
	if err == nil {
		st.used.Store(true)
		return nil
	}
	outcome := st.p.classify(err, st.sess.Reveal())
	if outcome != Discard && outcome != RenewNext {
		return nil
	}
	cctx, cancel := st.p.cleanupContext(ctx)
	defer cancel()
	var warnings []error
	storeErr := st.apply(cctx, outcome, &warnings)
	if len(warnings) > 0 {
		st.mu.Lock()
		st.warnings = append(st.warnings, warnings...)
		st.mu.Unlock()
	}
	if storeErr != nil {
		st.done.Store(false)
		return storeErr
	}
	return nil
}

func (st *leaseState[S]) apply(ctx context.Context, outcome Outcome, warnings *[]error) error {
	lock, err := st.p.lock(ctx, warnings)
	if err != nil {
		return err
	}
	defer lock.release()
	var mutate func(*envelope)
	if outcome == RenewNext {
		mutate = func(env *envelope) { env.RenewNext = true }
	}
	return st.p.rewriteIfCurrent(ctx, st.payload.Reveal(), mutate)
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
