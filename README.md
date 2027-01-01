# credkit

The name **credkit** is provisional; the current module path is unchanged.

[![CI](https://github.com/albertocavalcante/credkit/actions/workflows/ci.yml/badge.svg)](https://github.com/albertocavalcante/credkit/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/go-1.26-00ADD8?logo=go&logoColor=white)](https://go.dev)

Shared credential management primitives for Go CLI tools.

credkit provides the building blocks for multi-profile credential storage, resolution chains, session caching, token lifecycle tracking, and audit logging. It is designed to be imported by standalone CLI tools that each manage their own provider-specific authentication.

## Packages

| Package | Purpose |
|---------|---------|
| [`store`](store/) | Secure file I/O with XDG Base Directory compliance (0600/0700 permissions) |
| [`secret`](secret/) | Opaque secret storage backed by the macOS Keychain or secure files, with opt-in AES-256-GCM sealing |
| [`resolve`](resolve/) | Configurable credential resolution chain (flag > env > profile > prompt) |
| [`profile`](profile/) | Multi-profile CRUD with JSON storage and credential management |
| [`session`](session/) | TTL-based session caching for vault/provider keys |
| [`lease`](lease/) | Persist and reuse a signed-in session until it expires: cache, renew, sign in, with locking |
| [`token`](token/) | Token ledger for expiry monitoring and rotation planning |
| [`audit`](audit/) | Append-only JSON-lines audit log for credential operations |
| [`oauth`](oauth/) | OAuth authorization-code, PKCE, callback, and refresh primitives |
| [`sts`](sts/) | STS Provider interface, recoverable token rotation, health checks |

## Install

```
go get github.com/albertocavalcante/credkit
```

## Usage

### Credential Resolution Chain

```go
chain := &resolve.Chain{
    Steps: []resolve.Step{
        resolve.FlagStep(flagToken),
        resolve.EnvStep("SONAR_TOKEN", "SONARCLOUD_TOKEN"),
        resolve.FuncStep("profile", func() (string, bool) {
            data, err := profileMgr.LoadCredential(activeProfile)
            if err != nil {
                return "", false
            }
            return strings.TrimSpace(string(data)), true
        }),
        resolve.PromptStep("Token: "),
    },
}

result, err := chain.Resolve()
// result.Value = "the-token"
// result.Source = "env:SONAR_TOKEN,SONARCLOUD_TOKEN"
```

### Reusing a Signed-In Session (`lease`)

`lease` keeps an authenticated web session on disk and reuses it until it
expires. It is portal-agnostic and generic over your session type.

```mermaid
flowchart LR
    A[Acquire] --> B{Cached session valid<br/>for the margin?}
    B -- yes --> R{RefreshAt due?}
    R -- no --> L[Lease]
    R -- yes --> E{Renew succeeds?}
    E -- yes --> S
    E -- "no: Keep / RenewNext" --> L
    E -- "no: Discard" --> D
    B -- no --> C{Renew set<br/>and succeeds?}
    C -- yes --> S[Save] --> L
    C -- no --> D[SignIn] --> S
    L --> F["Finish(err): Keep / Discard / RenewNext"]
```

Plain storage is the default. A `secret.FileStore` writes 0600 files in a 0700
directory. Keep sessions and locks under the **state** directory
(`store.XDGStateDir`), not the config directory: they are regenerable.

```go
type Session struct {
    User    string    `json:"user"`
    Cookie  string    `json:"cookie"`
    Expires time.Time `json:"expires"`
}

state, err := store.XDGStateDir("mycli")
if err != nil {
    return err // without it the paths below would be relative
}
p, err := lease.New(lease.Config[Session]{
    Store:            secret.FileStore{Dir: filepath.Join(state, "sessions")},
    Key:              secret.Key{Service: "portal.example.com", Account: "alice"},
    LockDir:          filepath.Join(state, "locks"),
    Margin:           2 * time.Minute,
    LockWait:         2 * time.Minute, // default 30s is short next to interactive SSO/MFA
    Codec:            lease.JSONCodec[Session]{},
    Expiry:           func(s Session) (time.Time, bool) { return s.Expires, !s.Expires.IsZero() },
    Identity:         func(s Session) string { return s.User },
    ExpectedIdentity: "alice",
    SignIn:           func(ctx context.Context) (Session, error) { return portal.Login(ctx) },
    Classify: func(err error, s Session) lease.Outcome {
        switch {
        case errors.Is(err, portal.ErrUnauthorized) && time.Now().Before(s.Expires):
            return lease.RenewNext // revoked early: try renewing before a full sign-in
        case errors.Is(err, portal.ErrUnauthorized):
            return lease.Discard // expired and rejected
        default:
            return lease.Keep // maintenance, network errors, timeouts
        }
    },
})

l, err := p.Acquire(ctx)
if err != nil {
    return err
}
for _, w := range l.Warnings() { // corrupt entry, unavailable store or lock, ...
    fmt.Fprintln(os.Stderr, "warning:", w)
}
err = portal.Do(ctx, l.Session())
_ = l.Finish(ctx, err) // Discard deletes the cached session, Keep leaves it
```

Commands a CLI usually needs:

| Command | Call |
|---|---|
| `auth status` | `p.Status(ctx)`: presence, source, expiry, identity, freshness; never signs in, renews or exposes the session |
| `auth login` (force) | `p.AcquireFresh(ctx)`: ignores the cache and renewal, signs in, replaces the entry |
| `auth logout` | `p.Forget(ctx)`: deletes the entry under the lock; idempotent. `p.ForgetWithWarnings(ctx)` also reports `ErrLockUnavailable` |
| `auth refresh` / keep-alive | `p.Refresh(ctx)`: renews the stored session now and saves it; never signs in. `ErrNoSession` when nothing usable is stored, `ErrBackendUnavailable` when the store cannot be read |

Some services drop a session on the server after a period of inactivity, long
before its stated expiry, so by the time it leaves the margin renewal is too
late. Set `RefreshAt` (it requires `Renew`) to renew such a session early while
it is still valid, and call `Refresh` periodically as a keep-alive:

```go
// The server ends the session after 30 idle minutes; renew after 10.
cfg.RefreshAt = func(s Session) (time.Time, bool) {
    return s.LastActivity.Add(10 * time.Minute), !s.LastActivity.IsZero()
}
// Keep RefreshRetry well below the 20 minutes left (30 - 10), or one
// transient failure can hold off renewal until the session is lost.
cfg.RefreshRetry = time.Minute // the default
```

"Refresh" here means renewal: both features call `Renew` and report failures
with `ErrRenewFailed`.

- Once the refresh time is reached, `Acquire` tries `Renew` once under the
  lock. On success it saves and returns the renewed session. On failure it adds
  an `ErrRenewFailed` warning and returns the still-valid cached session, unless
  `Classify` says `Discard`, in which case it signs in.
- After a failed early renewal, `Acquire` waits `RefreshRetry` (default one
  minute) before trying again, so an outage does not make every call wait on
  `Renew`. A successful renewal clears the hold-off. A renewal cut short by the
  caller cancelling (Ctrl-C) records no hold-off; an expired caller deadline
  does. A stored hold-off further away than `RefreshRetry` (the clock stepped
  back) is ignored, so use the same `RefreshRetry` in every process sharing a
  `Key`.
- A due session never waits for the lock: if another process holds it (for
  example a slow `Refresh`), the lock cannot be opened, or the store cannot be
  re-read, `Acquire` returns the cached session with an `ErrRefreshSkipped`
  warning wrapping the cause. `Renew` was not called.
- `Status.RefreshDue` reports that `Acquire` would renew early now (only when
  `Fresh` and outside a hold-off); `Status.RefreshRetryAt` is when a pending
  hold-off ends. A new session that is already due adds an
  `ErrRefreshStillDue` warning: derive the refresh time from data `Renew`
  updates.
- `Refresh` ignores the hold-off. On failure it returns an error wrapping
  `ErrRenewFailed` and the `Renew` error, and applies `Classify` to the stored
  session: `Keep` leaves it, `Discard` deletes it and `RenewNext` flags it. It
  returns `ErrNoSession` when nothing usable is stored, and an
  `ErrBackendUnavailable` error when the store cannot be read. Calling `Finish`
  on its lease is optional unless you use the session and report a failure.
- A failed renewal only changes the stored entry while it still holds the
  session that failed, so a newer session saved meanwhile is left alone.

`Classify` also sees errors from `Renew`, with the cached session. `Finish` keeps
working when the context is cancelled (Ctrl-C does not lose a `Discard`), bounded
by `CleanupWait` (default: the smaller of `LockWait` and 10 seconds, so a long
`LockWait` for interactive sign-in does not make a cancelled `Finish` hang). A
`Finish` that ran without the lock adds `ErrLockUnavailable` to `l.Warnings()`.
A new session is also saved if the context ends as `Renew` or `SignIn` returns:
the write then has `CleanupWait` (default: 10 seconds) to finish.

Encryption is opt-in. Wrap any store in a `secret.SealedStore`; the 32-byte data
key lives in a separate store, typically the macOS Keychain, so it stays well
under the 4095-byte `security -i` line limit (`KeychainStore.Put` returns
`secret.ErrValueTooLarge` for larger values, so keep blobs in a `FileStore`):

```go
sealed := &secret.SealedStore{
    Blobs:      secret.FileStore{Dir: filepath.Join(state, "sessions")},
    Keys:       secret.KeychainStore{},
    KeyService: "mycli.example.com", // required, unique per application
}
// Use `sealed` as lease.Config.Store. A blob that cannot be opened returns
// secret.ErrSealedCorrupt and the provider treats the entry as absent.
```

> [!IMPORTANT]
> Threat model. Sealing protects data at rest against backups, file sync and
> accidental commits. It does not stop malware running as the same user: any
> process of that user can read Keychain items created through
> `/usr/bin/security`, including the data key. Plain `FileStore` remains the
> default; sealing is an opt-in layer, not a requirement.

Notes:

- A second process that needs a new session waits on an advisory
  `flock`/`LockFileEx` lock (bounded by `LockWait`; negative waits until the
  context ends), then re-reads what the first saved. Where locking is
  unsupported (some network filesystems) the provider runs unlocked and warns
  with `ErrLockUnavailable`.
- `lease.New` refuses a lock directory or store directory inside a git work tree
  or a cloud-synced folder (iCloud, Dropbox, OneDrive, Google Drive) unless
  `AllowUnsafeLocation` is set; expose that as an end-user override. A home
  directory that is itself a work tree (dotfiles) does not count.
- For a `SealedStore`, both the blob directory and a file-backed data key
  directory are checked (`secret.MultiLocator`).
- `store.CreateSecureAt` (used by `FileStore.Create` for the data key) hard-links
  a staged file into place. On filesystems without hard links (exFAT, some SMB
  and FUSE mounts) it falls back to an exclusive create, which is still
  create-only but lets a reader see a partial file; abandoned staging files are
  swept after ten minutes, and when the credential is removed.
- `Lease`, `lease.Secret` and the session never print through `fmt`, `slog` or
  JSON; use `l.Session()` deliberately.
- The stored envelope has a format version. An older binary treats a newer
  envelope as corrupt and replaces it, so do not mix versions on one cache.
- A margin at least as long as the session lifetime defeats caching; `Acquire`
  warns with `ErrShortLived`.

### Profile Management

```go
mgr, _ := profile.NewManager("myapp")

mgr.Save("work", &profile.Profile{
    Fields: map[string]string{"org": "acme", "zone": "example.com"},
})

mgr.SaveCredential("work", []byte(`{"type":"token","value":"abc"}`))
mgr.SetActive("work")

p, _ := mgr.Load("work")
cred, _ := mgr.LoadCredential("work")
```

### Session Caching

```go
mgr := session.NewManager(configDir, 4*time.Hour)

// Save after successful vault unlock
mgr.Save("bitwarden", sessionKey)

// Resolve with priority: explicit > env > cached
key, _ := mgr.Resolve("bitwarden", "", "COFRE_BW_SESSION", "BW_SESSION")
```

### Token Ledger

```go
ledger := token.NewLedger(filepath.Join(configDir, "tokens.json"))

expires := time.Now().Add(7 * 24 * time.Hour)
ledger.Record(&token.Metadata{
    Provider:  "sonarcloud",
    Name:      "cofre-sonarcloud-myapp-20250216T153042",
    ID:        "provider-token-id", // lets sts.Rotate remove the entry
    ExpiresAt: &expires,
    Scope:     map[string]string{"project": "myapp"},
    Source:    "cofre",
})

// Find tokens expiring soon
expiring, _ := ledger.Expiring(7 * 24 * time.Hour)
```

### Audit Logging

```go
logger := audit.NewLogger(filepath.Join(configDir, "audit.log"))

logger.Log(audit.Entry{
    Action:   "issue",
    Provider: "sonarcloud",
    TokenName: "cofre-sonarcloud-myapp",
    Success:  true,
    Source:   "cofre",
})

// Query recent events
entries, _ := logger.Query(time.Now().Add(-24*time.Hour), "sonarcloud")
```

### STS Provider & Rotation

```go
// Implement the Provider interface for your service.
type MyProvider struct { /* auth injected at construction */ }

func (p *MyProvider) Name() string { return "myservice" }
func (p *MyProvider) Issue(ctx context.Context, req *sts.IssueRequest) (*sts.Token, error) { ... }
func (p *MyProvider) Revoke(ctx context.Context, tokenID string) error { ... }
func (p *MyProvider) List(ctx context.Context) ([]*sts.Token, error) { ... }
func (p *MyProvider) Validate(ctx context.Context, tokenValue string) error { ... }

// Recoverable rotation: issue new → validate → record → revoke old
result, _ := sts.Rotate(ctx, provider, "old-token-id", &sts.IssueRequest{
    Name:  "rotated-token",
    Scope: map[string]string{"project": "myapp"},
    TTL:   24 * time.Hour,
},
    sts.WithTransition(5 * time.Minute),  // wait before revoking old
    sts.WithLedger(ledger),               // record in token ledger
    sts.WithAudit(auditLogger, "my-cli"), // log to audit trail
)

// Health metadata: classify expiry; unknown tokens have not been validated
report, _ := sts.CheckHealth(ctx, provider, ledger, 7*24*time.Hour)
total, valid, invalid, expired, expiringSoon := report.Counts()
```

## Design Principles

- **Stdlib-first**: `golang.org/x/term` supplies masked terminal input; `golang.org/x/sys/windows` supplies native ACL validation
- **XDG-compliant**: Respects an absolute `$XDG_CONFIG_HOME`, falls back to `~/.config/<app>`
- **Secure by default**: POSIX files at 0600 and directories at 0700; Windows validates explicitly provisioned private ACLs
- **Standalone-friendly**: Each CLI tool imports only what it needs, no orchestrator dependency
- **Thread-safe**: Ledger transactions are serialized across instances in this process; each audit logger supports concurrent use

## License

MIT

OAuth token requests refuse redirects and bound decompressed responses to 1 MiB.
Successful responses require a nonempty access token. Public token JSON decoding
replaces prior derived fields and rejects expiry arithmetic overflow.
Marshaling an `oauth.Token` writes its access and refresh tokens, with the expiry
in `credkit_expires_at`, so marshal it only into protected storage.

Use `AuthCodeURLChecked` to receive invalid-configuration errors. Configure
`CallbackOptions.ExpectedState` to reject unrelated callbacks before consuming
the pending login; error callbacks preserve state too. Without that option,
the application must verify state on successful and error redirects.

`sts.Rotate` returns partial progress after issuance even when later work fails.
Inspect the returned replacement and progress flags before retrying; rollback,
ledger and audit failures are reported. A configured ledger records the validated
replacement before old-token revocation. Cleanup after failed validation uses a
fresh context with a five-second timeout. These remote and local steps are not
an atomic transaction.

`sts.CheckHealth` reports ledger metadata rather than provider validation.
Tokens without an expiry warning are in `report.Unknown`, not `report.Valid`.
`Counts` retains its five return values; its total includes Unknown entries,
whose count is available as `len(report.Unknown)`.

Profile, session and file-secret managers treat their configured directory as
the trusted storage root, including an intentional symlink at that root. Managed
descendant directories and files must not be symlinks. Rooted IO uses `os.Root`
and platform-specific permission checks. Reads and listings never create paths or repair permissions;
unsafe permissions return `store.ErrUnsafePath`. Secure existence checks return
false for unsafe paths. On POSIX systems, already-private read-only files and
directories retain their modes, including 0400 files and 0500 directories. Removal also requires
already-private parents and never adjusts modes.
The absolute-path store helpers trust their immediate parent. Call the `*At`
functions with an explicit application root to constrain descendant traversal.
That parent, like `EnsureDir`'s argument, may be a symlink to a directory, whose
mode writes then repair.
Audit appends reject symlinks/nonregular files and repair overly broad file modes.
Loggers keep an empty `<log>.lock` file beside the log, so that an entry written
after a cut-off line starts on its own line.

`token.Ledger.FindByID` now matches provider-native IDs exactly and rejects empty
IDs. Use `FindByName` for the former display-name fallback. This prevents a
name collision from selecting the wrong token.

Profile and session resolution treat only missing files as absent; failed reads
and corrupt cache contents now return errors. Session files include precise
`expires_at` timestamps while old `ttl_seconds` files remain readable. Positive
fractional TTLs retain their precision; negative TTLs expire immediately.

Keychain writes now mark base64 encoding in the item's kind metadata. An
unmarked legacy value beginning with `b64:` returns `secret.ErrAmbiguousEncoding`
by default, because its bytes could be either literal or encoded. For migration,
set `KeychainStore.LegacyEncoding` to `secret.LegacyPlain` or `secret.LegacyBase64`
according to the known old format, read the value, then save it with `Put`. New
marked entries decode consistently regardless of that migration policy.


### Migration examples and storage guarantees

The executable examples cover [rotation recovery](sts/example_test.go),
[unknown health](sts/example_test.go), [exact ID versus name lookup](token/example_test.go),
and [rooted credential IO](store/example_test.go). Run them with
`go test ./sts ./token ./store -run Example`. The [Keychain migration example](secret/example_test.go)
shares its implementation with `TestKeychainLegacyMigrationRealSecurity`, which
executes both known legacy formats using temporary native Keychain items on macOS.
The standalone example is compiled but does not run against a user's credentials.

Ledger read-modify-write transactions share one process-wide mutex, including
independent `Ledger` instances and filesystem aliases. This intentionally also
serializes unrelated ledger files; these metadata operations favor correctness
and simple lock ownership over parallel file IO. Multiple processes must coordinate
externally around the complete transaction. Atomic file replacement alone does not
prevent lost updates from independent processes.

Secure writes sync and close a temporary file before replacing the destination.
Readers on a filesystem with atomic rename observe a complete old or new value.
A failed replacement preserves the previous file and removes its temporary file.
An abrupt process termination can leave an owner-only temporary file; no automatic
recovery or power-loss durability guarantee is provided. In particular, the parent
directory is not synced. Concurrent secure reads can return `store.ErrUnsafePath`
when the destination changes between identity checks; retry the read when replacing
credentials concurrently. Filesystem operations and permission guarantees remain
subject to the host filesystem and operating system.

The pure fuzz targets can be run separately without making network requests or
invoking the Keychain CLI per input:

```sh
go test ./oauth -run '^$' -fuzz '^FuzzTokenUnmarshal$' -fuzztime 30s -parallel 2
go test ./oauth -run '^$' -fuzz '^FuzzAuthCodeURLReservedParameters$' -fuzztime 30s -parallel 2
go test ./secret -run '^$' -fuzz '^FuzzKeychainEncodingMetadata$' -fuzztime 30s -parallel 2
```

Secure reads now reject overly broad existing permissions instead of repairing
them as a side effect. This keeps credential resolution and consumer dry runs
free of permission changes. Provision private directories explicitly before
reading existing data, or repair known paths in a separate authorized migration.
On POSIX systems, the core `WriteSecure`, `WriteSecureAt`, and `OpenAppendSecure`
operations still repair the paths they manage to 0700 directories and 0600 files. Operations
that first load existing metadata, including ledger mutators, can fail with
`ErrUnsafePath` before writing and require explicit provisioning or migration.
A missing path under an unsafe existing root is reported as unsafe rather than
silently treated as absent.


### Windows storage boundary

Windows mode bits report read-only attributes, not file access control. Storage
therefore validates the security descriptor of each opened directory/file handle.
The owner and every access-granting ACE must identify the effective calling user,
LocalSystem, or BUILTIN\Administrators. Missing/null DACLs, other principals, and
unsupported object-specific or conditional ACE forms fail closed. Broad grants
are rejected even when inheritance-only, because they could expose new children.
Applications using thread impersonation must keep that identity bound to its OS
thread while performing storage operations.

Provision a private application directory with private inheritable ACLs before
using file-backed credentials. Existing user-profile or temporary directories can
grant additional accounts access; their location alone is not proof of privacy.
Reads, existence checks, writes and appends never repair Windows ACLs or change
read-only attributes. A private read-only file remains readable. Writes validate
parents and new staging files before writing credential bytes; permission failures
return an error instead of silently accepting broader access. This library does
not provide a Windows ACL migration or installation command.

Replacement uses the operating system's rename operation; atomicity depends on
the OS and filesystem. On Windows, an external handle opened without delete sharing
can prevent replacement. Such failures preserve the previous credential and are
returned to the caller. Credential reads through this library use rooted handles
that permit delete sharing; callers must still handle concurrent identity-check
failures as described above.

Windows CI runs `scripts/check-windows.ps1`: build, uncached native tests and vet.
Its temporary fixtures inherit an explicitly private ACL created only on a new
task-owned directory; the script restores process environment and removes that
directory afterward. POSIX mode-only tests are replaced by native ACL tests on
Windows. Symlink-only subtests skip when the OS reports missing symlink privilege;
traversal and nonregular-file tests still run. macOS/Linux retain race-enabled CI.
