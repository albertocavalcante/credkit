package lease_test

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/albertocavalcante/credkit/lease"
	"github.com/albertocavalcante/credkit/oauth"
	"github.com/albertocavalcante/credkit/secret"
)

func newTokenProvider(t *testing.T, st secret.Store, signIn func(context.Context) (oauth.Token, error)) *lease.Provider[oauth.Token] {
	t.Helper()
	p, err := lease.New(lease.Config[oauth.Token]{
		Store:   st,
		Key:     testKey,
		LockDir: filepath.Join(t.TempDir(), "locks"),
		Codec:   lease.JSONCodec[oauth.Token]{},
		Expiry:  func(tok oauth.Token) (time.Time, bool) { return tok.ExpiresAt, !tok.ExpiresAt.IsZero() },
		SignIn:  signIn,
		Clock:   func() time.Time { return t0 },
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestOAuthTokenSurvivesTheCache(t *testing.T) {
	want := oauth.Token{
		AccessToken: "invented-access", RefreshToken: "invented-refresh", TokenType: "Bearer",
		Scope: "read write", ExpiresAt: t0.Add(time.Hour).Add(123 * time.Nanosecond),
		Extra: map[string]any{"id_token": "invented-id", "expires_at": float64(12345)},
	}
	p := newTokenProvider(t, newMem(), func(context.Context) (oauth.Token, error) { return want, nil })
	if _, err := p.Acquire(t.Context()); err != nil {
		t.Fatal(err)
	}
	l, err := p.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if l.Source() != lease.FromCache {
		t.Fatalf("source = %v, want cache", l.Source())
	}
	got := l.Session()
	if !got.ExpiresAt.Equal(want.ExpiresAt) {
		t.Errorf("ExpiresAt = %v, want %v", got.ExpiresAt, want.ExpiresAt)
	}
	got.ExpiresAt = want.ExpiresAt
	if !reflect.DeepEqual(got, want) {
		t.Errorf("cached token differs: %#v", got)
	}
}

// Earlier releases saved a token as an empty object. Reusing that entry hands
// the caller an empty access token until the service rejects it.
func TestEmptySavedSessionIsReplaced(t *testing.T) {
	st := newMem()
	st.data[testKey] = []byte(`{"v":1,"source":"signed-in","session":"e30="}`)
	signIns := 0
	p := newTokenProvider(t, st, func(context.Context) (oauth.Token, error) {
		signIns++
		return oauth.Token{AccessToken: "invented-access"}, nil
	})
	l, err := p.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if signIns != 1 || l.Session().AccessToken != "invented-access" {
		t.Fatalf("signIns=%d source=%v", signIns, l.Source())
	}
	if !errors.Is(errors.Join(l.Warnings()...), lease.ErrCorruptEntry) {
		t.Errorf("warnings = %v, want ErrCorruptEntry", l.Warnings())
	}
}

// encoding/json fills a field from a name in any case, so such a name must not
// also stay in Extra: saved again, it would restart the expiry on every load.
func TestCaseVariantNamesDoNotSurviveTheCache(t *testing.T) {
	st := newMem()
	p := newTokenProvider(t, st, func(context.Context) (oauth.Token, error) {
		var tok oauth.Token
		err := json.Unmarshal([]byte(`{"access_token":"invented-access","Expires_In":3600,"Refresh_Token":"invented-refresh"}`), &tok)
		tok.RefreshToken = ""
		tok.ExpiresAt = t0.Add(time.Hour)
		return tok, err
	})
	if _, err := p.Acquire(t.Context()); err != nil {
		t.Fatal(err)
	}
	l, err := p.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	got := l.Session()
	if !got.ExpiresAt.Equal(t0.Add(time.Hour)) || got.RefreshToken != "" || got.Extra != nil {
		t.Errorf("ExpiresAt=%v refresh kept=%v extras=%d", got.ExpiresAt, got.RefreshToken != "", len(got.Extra))
	}
}

// Only an oauth.Token saved as an empty object is known to be unusable.
func TestOtherSessionsMayEncodeAsAnEmptyObject(t *testing.T) {
	type marker struct {
		User string `json:"user,omitempty"`
	}
	signIns := 0
	p, err := lease.New(lease.Config[marker]{
		Store: newMem(), Key: testKey, LockDir: filepath.Join(t.TempDir(), "locks"),
		Codec:  lease.JSONCodec[marker]{},
		SignIn: func(context.Context) (marker, error) { signIns++; return marker{}, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := p.Acquire(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if signIns != 1 {
		t.Errorf("signIns = %d, want 1", signIns)
	}
	if _, err := (lease.JSONCodec[*oauth.Token]{}).Decode([]byte(`{}`)); err == nil {
		t.Error("an empty saved *oauth.Token must be refused")
	}
}
