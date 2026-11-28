package secret

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"strconv"
	"sync"
)

var (
	// ErrSealedCorrupt is returned when a stored value cannot be opened: the
	// envelope is malformed, it was tampered with or bound to another Key, or
	// its data key is missing or invalid. Callers should treat the entry as
	// absent; SealedStore fails closed and never returns unauthenticated bytes.
	ErrSealedCorrupt = errors.New("sealed secret cannot be opened")
	// ErrSealedKeyMissing is returned alongside ErrSealedCorrupt when the data
	// key an envelope names no longer exists in the key store.
	ErrSealedKeyMissing = errors.New("sealed secret data key missing")
)

const (
	sealedMagic      = "CKS"
	sealedFormat     = 1
	sealedHeaderLen  = len(sealedMagic) + 2 // magic, format, key version
	sealedDataKeyLen = 32
)

// SealedStore is an opt-in encryption layer over any Store. Values are sealed
// with AES-256-GCM before they reach Blobs, so a plain FileStore holds only
// ciphertext. The 32-byte data key lives in a separate Keys store, typically a
// KeychainStore, so the key never sits next to the data it protects.
//
// Envelope layout: "CKS" | format (1) | key version (1) | nonce (12) |
// ciphertext+tag. The associated data covers the header and the Key's Service
// and Account, so a blob copied to another Key, or a downgraded header, fails
// to open. Data keys are named "key-v<N>" under KeyService in Keys; Put seals
// with KeyVersion and Get opens with the version recorded in the envelope, so
// rotation is raising KeyVersion while old entries stay readable until
// DestroyKey. A binary that does not know a newer envelope format reports
// ErrSealedCorrupt, and a caller that treats that as absent will delete it, so
// do not run older binaries against a store a newer one has written.
//
// The data key is generated on first Put. When Keys implements Creator
// (KeychainStore and FileStore do) creation is create-only, so concurrent
// first Puts from separate processes converge on one key. Otherwise they can
// race and the losing process's values become unreadable.
//
// Threat model: sealing protects data at rest against backups, file sync and
// accidental commits. It does not hide values from malware running as the same
// user: on macOS any process of that user can read Keychain items created
// through /usr/bin/security, so the data key is not a barrier to local code.
type SealedStore struct {
	// Blobs holds sealed envelopes. Required.
	Blobs Store
	// Keys holds data keys. Required.
	Keys Store
	// KeyService is the Service under which this application's data keys are
	// stored in Keys. Required, and unique per application: DestroyKey deletes
	// by this name, so a shared name would let one tool wipe another's data.
	KeyService string
	// KeyVersion selects the data key used to seal new values. Zero means 1.
	KeyVersion uint8

	mu sync.Mutex
}

var (
	_ Store   = (*SealedStore)(nil)
	_ Locator = (*SealedStore)(nil)

	_ MultiLocator = (*SealedStore)(nil)
)

// Location returns the location of Blobs when it reports one, so a file-backed
// sealed store can be checked for unsafe locations.
func (s *SealedStore) Location() string {
	if l, ok := s.Blobs.(Locator); ok {
		return l.Location()
	}
	return ""
}

// Locations returns the locations of Blobs and Keys that report one, so a
// caller can check both for unsafe locations. A data key store that is not
// file-backed (a KeychainStore) contributes nothing.
func (s *SealedStore) Locations() []string {
	var out []string
	for _, st := range []Store{s.Blobs, s.Keys} {
		if l, ok := st.(Locator); ok && l.Location() != "" {
			out = append(out, l.Location())
		}
	}
	return out
}

func (s *SealedStore) version() uint8 {
	if s.KeyVersion == 0 {
		return 1
	}
	return s.KeyVersion
}

func (s *SealedStore) keyRef(version uint8) Key {
	return Key{Service: s.KeyService, Account: "key-v" + strconv.Itoa(int(version))}
}

func (s *SealedStore) check() error {
	if s.Blobs == nil || s.Keys == nil || validateKey(Key{Service: s.KeyService, Account: "key"}) != nil {
		return errors.New("sealed store requires Blobs, Keys and KeyService")
	}
	return nil
}

// Put seals value and stores it under key.
func (s *SealedStore) Put(ctx context.Context, key Key, value []byte) error {
	if err := s.check(); err != nil {
		return err
	}
	if err := validateKey(key); err != nil {
		return err
	}
	version := s.version()
	dataKey, err := s.loadOrCreateKey(ctx, version)
	if err != nil {
		return err
	}
	aead, err := newAEAD(dataKey)
	if err != nil {
		return err
	}
	header := []byte{sealedMagic[0], sealedMagic[1], sealedMagic[2], sealedFormat, version}
	// The random-nonce AEAD generates a fresh nonce and prepends it.
	envelope := aead.Seal(bytes.Clone(header), nil, value, associatedData(header, key)) //nolint:gosec // G407 false positive: NewGCMWithRandomNonce requires an empty nonce (it panics otherwise) and generates its own
	if err := s.Blobs.Put(ctx, key, envelope); err != nil {
		return fmt.Errorf("put sealed secret: %w", err)
	}
	return nil
}

// Get opens the value stored under key. ErrNotFound means nothing is stored;
// ErrSealedCorrupt means something is stored but cannot be trusted.
func (s *SealedStore) Get(ctx context.Context, key Key) ([]byte, error) {
	if err := s.check(); err != nil {
		return nil, err
	}
	if err := validateKey(key); err != nil {
		return nil, err
	}
	envelope, err := s.Blobs.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	if len(envelope) < sealedHeaderLen+12+16 || string(envelope[:len(sealedMagic)]) != sealedMagic ||
		envelope[len(sealedMagic)] != sealedFormat {
		return nil, fmt.Errorf("%w: unrecognized envelope", ErrSealedCorrupt)
	}
	header := envelope[:sealedHeaderLen]
	version := header[sealedHeaderLen-1]
	dataKey, err := s.Keys.Get(ctx, s.keyRef(version))
	if errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("%w: %w", ErrSealedCorrupt, ErrSealedKeyMissing)
	}
	if err != nil {
		return nil, fmt.Errorf("get sealed data key: %w", err)
	}
	aead, err := newAEAD(dataKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSealedCorrupt, err)
	}
	plain, err := aead.Open(nil, nil, envelope[sealedHeaderLen:], associatedData(header, key))
	if err != nil {
		return nil, fmt.Errorf("%w: authentication failed", ErrSealedCorrupt)
	}
	return plain, nil
}

// Delete removes the sealed blob for key. It is idempotent.
func (s *SealedStore) Delete(ctx context.Context, key Key) error {
	if err := s.check(); err != nil {
		return err
	}
	return s.Blobs.Delete(ctx, key)
}

// Purge deletes the blobs for keys. It continues past failures and returns
// them joined, so one broken entry does not leave the rest behind.
func (s *SealedStore) Purge(ctx context.Context, keys ...Key) error {
	var errs []error
	for _, key := range keys {
		if err := s.Delete(ctx, key); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// DestroyKey deletes data key version, making every value sealed with it
// permanently unreadable (crypto-shredding). It is idempotent.
func (s *SealedStore) DestroyKey(ctx context.Context, version uint8) error {
	if err := s.check(); err != nil {
		return err
	}
	if version == 0 {
		return errors.New("sealed store key version starts at 1")
	}
	return s.Keys.Delete(ctx, s.keyRef(version))
}

func (s *SealedStore) loadOrCreateKey(ctx context.Context, version uint8) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ref := s.keyRef(version)
	dataKey, err := s.Keys.Get(ctx, ref)
	if err == nil {
		return validDataKey(dataKey)
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("get sealed data key: %w", err)
	}
	fresh := make([]byte, sealedDataKeyLen)
	if _, err = rand.Read(fresh); err != nil {
		return nil, fmt.Errorf("generate sealed data key: %w", err)
	}
	creator, ok := s.Keys.(Creator)
	if !ok {
		if err = s.Keys.Put(ctx, ref, fresh); err != nil {
			return nil, fmt.Errorf("put sealed data key: %w", err)
		}
		return fresh, nil
	}
	err = creator.Create(ctx, ref, fresh)
	if errors.Is(err, ErrExists) {
		// Another process created the key first; use theirs.
		winner, getErr := s.Keys.Get(ctx, ref)
		if getErr != nil {
			return nil, fmt.Errorf("get sealed data key: %w", getErr)
		}
		return validDataKey(winner)
	}
	if err != nil {
		return nil, fmt.Errorf("create sealed data key: %w", err)
	}
	return fresh, nil
}

func validDataKey(dataKey []byte) ([]byte, error) {
	if len(dataKey) != sealedDataKeyLen {
		return nil, fmt.Errorf("%w: data key has the wrong length", ErrSealedCorrupt)
	}
	return dataKey, nil
}

func newAEAD(dataKey []byte) (cipher.AEAD, error) {
	if len(dataKey) != sealedDataKeyLen {
		return nil, errors.New("data key has the wrong length")
	}
	block, err := aes.NewCipher(dataKey)
	if err != nil {
		return nil, fmt.Errorf("build cipher: %w", err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, fmt.Errorf("build cipher: %w", err)
	}
	return aead, nil
}

// associatedData binds the envelope header and the Key. The NUL separator is
// safe because validateKey rejects NUL in both fields.
func associatedData(header []byte, key Key) []byte {
	aad := make([]byte, 0, len(header)+len(key.Service)+len(key.Account)+1)
	aad = append(aad, header...)
	aad = append(aad, key.Service...)
	aad = append(aad, 0)
	aad = append(aad, key.Account...)
	return aad
}
