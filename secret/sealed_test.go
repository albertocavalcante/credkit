package secret_test

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/albertocavalcante/credkit/secret"
)

type memStore struct {
	mu   sync.Mutex
	data map[secret.Key][]byte
	puts int
}

func newMem() *memStore { return &memStore{data: map[secret.Key][]byte{}} }

func (m *memStore) Put(_ context.Context, k secret.Key, v []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data[k] = bytes.Clone(v)
	m.puts++
	return nil
}

func (m *memStore) Get(_ context.Context, k secret.Key) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.data[k]
	if !ok {
		return nil, secret.ErrNotFound
	}
	return bytes.Clone(v), nil
}

func (m *memStore) Delete(_ context.Context, k secret.Key) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, k)
	return nil
}

var (
	keyA         = secret.Key{Service: "example.com", Account: "alice"}
	keyB         = secret.Key{Service: "example.com", Account: "bob"}
	otherService = secret.Key{Service: "other.example.com", Account: "alice"}
	plaintext    = []byte("session-cookie-value")
	keyService   = "mycli.example.com"
	dataKeyRef   = secret.Key{Service: keyService, Account: "key-v1"}
)

func newSealed() (*secret.SealedStore, *memStore, *memStore) {
	blobs, keys := newMem(), newMem()
	return &secret.SealedStore{Blobs: blobs, Keys: keys, KeyService: keyService}, blobs, keys
}

func TestSealedStoreRoundTrip(t *testing.T) {
	s, blobs, keys := newSealed()
	if err := s.Put(t.Context(), keyA, plaintext); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blobs.data[keyA], plaintext) {
		t.Fatal("plaintext reached the blob store")
	}
	if got := keys.data[dataKeyRef]; len(got) != 32 {
		t.Fatalf("data key length = %d, want 32", len(got))
	}
	got, err := s.Get(t.Context(), keyA)
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("Get() = %q, %v", got, err)
	}
	// Reuse the key; a second Put must not regenerate it.
	before := keys.puts
	if err := s.Put(t.Context(), keyB, []byte("other")); err != nil {
		t.Fatal(err)
	}
	if keys.puts != before {
		t.Fatal("data key regenerated on second Put")
	}
	if err := s.Delete(t.Context(), keyA); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(t.Context(), keyA); !errors.Is(err, secret.ErrNotFound) {
		t.Fatalf("Get() after Delete error = %v, want ErrNotFound", err)
	}
	if err := s.Delete(t.Context(), keyA); err != nil {
		t.Fatalf("Delete() not idempotent: %v", err)
	}
}

func TestSealedStoreFailsClosed(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(blobs, keys *memStore)
		get     secret.Key
		wantKey bool
	}{
		{"flipped ciphertext bit", func(b, _ *memStore) { b.data[keyA][len(b.data[keyA])-1] ^= 1 }, keyA, false},
		{"flipped header version", func(b, _ *memStore) { b.data[keyA][3] = 9 }, keyA, false},
		{"truncated", func(b, _ *memStore) { b.data[keyA] = b.data[keyA][:10] }, keyA, false},
		{"plain bytes", func(b, _ *memStore) { b.data[keyA] = []byte("not an envelope at all, plain") }, keyA, false},
		{"copied to another Key", func(b, _ *memStore) { b.data[keyB] = b.data[keyA] }, keyB, false},
		{"copied to another Service", func(b, _ *memStore) { b.data[otherService] = b.data[keyA] }, otherService, false},
		{"data key missing", func(_, k *memStore) { delete(k.data, dataKeyRef) }, keyA, true},
		{"data key replaced", func(_, k *memStore) { k.data[dataKeyRef] = bytes.Repeat([]byte{7}, 32) }, keyA, false},
		{"data key wrong length", func(_, k *memStore) { k.data[dataKeyRef] = []byte("short") }, keyA, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, blobs, keys := newSealed()
			if err := s.Put(t.Context(), keyA, plaintext); err != nil {
				t.Fatal(err)
			}
			tc.mutate(blobs, keys)
			got, err := s.Get(t.Context(), tc.get)
			if !errors.Is(err, secret.ErrSealedCorrupt) {
				t.Fatalf("Get() error = %v, want ErrSealedCorrupt", err)
			}
			if tc.wantKey != errors.Is(err, secret.ErrSealedKeyMissing) {
				t.Fatalf("ErrSealedKeyMissing = %v, want %v", !tc.wantKey, tc.wantKey)
			}
			if got != nil {
				t.Fatal("Get() returned bytes on failure")
			}
		})
	}
}

func TestSealedStoreKeyRotation(t *testing.T) {
	s, _, keys := newSealed()
	if err := s.Put(t.Context(), keyA, plaintext); err != nil {
		t.Fatal(err)
	}
	s.KeyVersion = 2
	if err := s.Put(t.Context(), keyB, []byte("new")); err != nil {
		t.Fatal(err)
	}
	if len(keys.data) != 2 {
		t.Fatalf("data keys = %d, want 2", len(keys.data))
	}
	for _, k := range []secret.Key{keyA, keyB} {
		if _, err := s.Get(t.Context(), k); err != nil {
			t.Fatalf("Get(%v) after rotation: %v", k, err)
		}
	}
	if err := s.DestroyKey(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(t.Context(), keyA); !errors.Is(err, secret.ErrSealedKeyMissing) {
		t.Fatalf("Get() with destroyed key = %v", err)
	}
	if _, err := s.Get(t.Context(), keyB); err != nil {
		t.Fatalf("v2 entry unreadable: %v", err)
	}
}

func TestSealedStorePurgeAndValidation(t *testing.T) {
	s, blobs, _ := newSealed()
	_ = s.Put(t.Context(), keyA, plaintext)
	_ = s.Put(t.Context(), keyB, plaintext)
	if err := s.Purge(t.Context(), keyA, keyB); err != nil || len(blobs.data) != 0 {
		t.Fatalf("Purge() = %v, left %d", err, len(blobs.data))
	}
	if err := s.Put(t.Context(), secret.Key{}, plaintext); !errors.Is(err, secret.ErrInvalidKey) {
		t.Fatalf("Put(empty key) = %v", err)
	}
	if err := (&secret.SealedStore{}).Put(t.Context(), keyA, plaintext); err == nil {
		t.Fatal("Put() without stores succeeded")
	}
	if err := s.DestroyKey(t.Context(), 0); err == nil {
		t.Fatal("DestroyKey(0) succeeded")
	}
	if err := (&secret.SealedStore{Blobs: newMem(), Keys: newMem()}).Put(t.Context(), keyA, plaintext); err == nil {
		t.Fatal("Put() without KeyService succeeded")
	}
}

func TestSealedStoreOverFileStore(t *testing.T) {
	dir := t.TempDir()
	s := &secret.SealedStore{Blobs: secret.FileStore{Dir: dir + "/blobs"}, Keys: secret.FileStore{Dir: dir + "/keys"}, KeyService: keyService}
	if err := s.Put(t.Context(), keyA, plaintext); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Get(t.Context(), keyA); err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("Get() = %q, %v", got, err)
	}
}

func TestSealedStoreLocation(t *testing.T) {
	dir := t.TempDir()
	s := &secret.SealedStore{Blobs: secret.FileStore{Dir: dir}, Keys: newMem(), KeyService: keyService}
	if got := s.Location(); got != dir {
		t.Fatalf("Location() = %q, want %q", got, dir)
	}
	if got := (&secret.SealedStore{Blobs: newMem()}).Location(); got != "" {
		t.Fatalf("Location() of non-file store = %q", got)
	}
}

// raceKeys loses the create race: the key is absent when first read, and by
// the time Create runs another process has planted its own.
type raceKeys struct {
	*memStore
	planted []byte
	read    bool
}

func (r *raceKeys) Get(ctx context.Context, k secret.Key) ([]byte, error) {
	if !r.read {
		r.read = true
		return nil, secret.ErrNotFound
	}
	return r.memStore.Get(ctx, k)
}

func (r *raceKeys) Create(_ context.Context, k secret.Key, _ []byte) error {
	r.data[k] = r.planted
	return secret.ErrExists
}

func TestSealedStoreUsesWinnerOfKeyCreationRace(t *testing.T) {
	keys := &raceKeys{memStore: newMem(), planted: bytes.Repeat([]byte{9}, 32)}
	s := &secret.SealedStore{Blobs: newMem(), Keys: keys, KeyService: keyService}
	if err := s.Put(t.Context(), keyA, plaintext); err != nil {
		t.Fatal(err)
	}
	// A second store sharing only the key store, as another process would.
	other := &secret.SealedStore{Blobs: s.Blobs, Keys: keys.memStore, KeyService: keyService}
	if got, err := other.Get(t.Context(), keyA); err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("Get() with the winner's key = %q, %v", got, err)
	}
}

func TestFileStoreCreateIsCreateOnly(t *testing.T) {
	fs := secret.FileStore{Dir: t.TempDir()}
	if err := fs.Create(t.Context(), keyA, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := fs.Create(t.Context(), keyA, []byte("second")); !errors.Is(err, secret.ErrExists) {
		t.Fatalf("second Create() = %v, want ErrExists", err)
	}
	if got, _ := fs.Get(t.Context(), keyA); string(got) != "first" {
		t.Fatalf("Create replaced the value: %q", got)
	}
	var _ secret.Creator = fs
	var _ secret.Locator = fs
}

func TestSealedStoreLocationsReportBlobsAndFileKeys(t *testing.T) {
	blobs, keys := t.TempDir(), t.TempDir()
	both := &secret.SealedStore{Blobs: secret.FileStore{Dir: blobs}, Keys: secret.FileStore{Dir: keys}, KeyService: keyService}
	if got := both.Locations(); len(got) != 2 || got[0] != blobs || got[1] != keys {
		t.Fatalf("Locations() = %v, want blobs and keys", got)
	}
	// A key store that is not file-backed (like the Keychain) adds nothing.
	one := &secret.SealedStore{Blobs: secret.FileStore{Dir: blobs}, Keys: newMem(), KeyService: keyService}
	if got := one.Locations(); len(got) != 1 || got[0] != blobs {
		t.Fatalf("Locations() = %v, want only blobs", got)
	}
	if got := one.Location(); got != blobs {
		t.Fatalf("Location() = %q, want blobs", got)
	}
	var _ secret.MultiLocator = one
}
