package secret

import (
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
	// DefaultSealedKeyService is the key-store service used when
	// SealedStore.KeyService is empty.
	DefaultSealedKeyService = "credkit.sealed"
)

// SealedStore is an opt-in encryption layer over any Store. Values are sealed
// with AES-256-GCM before they reach Blobs, so a plain FileStore holds only
// ciphertext. The 32-byte data key lives in a separate Keys store, typically a
// KeychainStore, so the key never sits next to the data it protects.
//
// Envelope layout: "CKS" | format (1) | key version (1) | nonce (12) |
// ciphertext+tag. The associated data covers the header and the Key's Service
// and Account, so a blob copied to another Key, or a downgraded header, fails
// to open. Data keys are named "key-v<N>" in Keys; Put seals with KeyVersion
// and Get opens with the version recorded in the envelope, so rotation is
// raising KeyVersion while old entries stay readable until DestroyKey.
//
// The data key is generated on first Put. Concurrent first Puts from separate
// processes can race on key creation; serialize them (package lease does).
// SealedStore protects data at rest only; it does not hide a value from a
// process that can read both stores.
type SealedStore struct {
	// Blobs holds sealed envelopes. Required.
	Blobs Store
	// Keys holds data keys. Required.
	Keys Store
	// KeyService is the Service under which data keys are stored in Keys.
	// Empty selects DefaultSealedKeyService.
	KeyService string
	// KeyVersion selects the data key used to seal new values. Zero means 1.
	KeyVersion int

	mu sync.Mutex
}

var _ Store = (*SealedStore)(nil)

func (s *SealedStore) service() string {
	if s.KeyService == "" {
		return DefaultSealedKeyService
	}
	return s.KeyService
}

func (s *SealedStore) version() (int, error) {
	v := s.KeyVersion
	if v == 0 {
		v = 1
	}
	if v < 1 || v > 255 {
		return 0, errors.New("sealed store key version must be between 1 and 255")
	}
	return v, nil
}

func (s *SealedStore) keyRef(version int) Key {
	return Key{Service: s.service(), Account: "key-v" + strconv.Itoa(version)}
}

func (s *SealedStore) check() error {
	if s.Blobs == nil || s.Keys == nil {
		return errors.New("sealed store requires Blobs and Keys")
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
	version, err := s.version()
	if err != nil {
		return err
	}
	dataKey, err := s.loadOrCreateKey(ctx, version)
	if err != nil {
		return err
	}
	aead, err := newAEAD(dataKey)
	if err != nil {
		return err
	}
	header := []byte{sealedMagic[0], sealedMagic[1], sealedMagic[2], sealedFormat, byte(version & 0xff)}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("seal secret: %w", err)
	}
	envelope := make([]byte, 0, len(header)+len(nonce)+len(value)+aead.Overhead())
	envelope = append(envelope, header...)
	envelope = append(envelope, nonce...)
	envelope = aead.Seal(envelope, nonce, value, associatedData(header, key))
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
	version := int(header[sealedHeaderLen-1])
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
	rest := envelope[sealedHeaderLen:]
	nonce, ciphertext := rest[:aead.NonceSize()], rest[aead.NonceSize():]
	plain, err := aead.Open(nil, nonce, ciphertext, associatedData(header, key))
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
func (s *SealedStore) DestroyKey(ctx context.Context, version int) error {
	if err := s.check(); err != nil {
		return err
	}
	if version < 1 || version > 255 {
		return errors.New("sealed store key version must be between 1 and 255")
	}
	return s.Keys.Delete(ctx, s.keyRef(version))
}

func (s *SealedStore) loadOrCreateKey(ctx context.Context, version int) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ref := s.keyRef(version)
	dataKey, err := s.Keys.Get(ctx, ref)
	if err == nil {
		if len(dataKey) != sealedDataKeyLen {
			return nil, fmt.Errorf("%w: data key has the wrong length", ErrSealedCorrupt)
		}
		return dataKey, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("get sealed data key: %w", err)
	}
	fresh := make([]byte, sealedDataKeyLen)
	if _, err = rand.Read(fresh); err != nil {
		return nil, fmt.Errorf("generate sealed data key: %w", err)
	}
	if err = s.Keys.Put(ctx, ref, fresh); err != nil {
		return nil, fmt.Errorf("put sealed data key: %w", err)
	}
	// Use what the store now holds, so a lost cross-process race still seals
	// with the surviving key.
	stored, err := s.Keys.Get(ctx, ref)
	if err != nil || len(stored) != sealedDataKeyLen {
		return nil, errors.New("put sealed data key: write could not be verified")
	}
	return stored, nil
}

func newAEAD(dataKey []byte) (cipher.AEAD, error) {
	if len(dataKey) != sealedDataKeyLen {
		return nil, errors.New("data key has the wrong length")
	}
	block, err := aes.NewCipher(dataKey)
	if err != nil {
		return nil, fmt.Errorf("build cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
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
