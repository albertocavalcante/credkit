package oauth_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/albertocavalcante/credkit/oauth"
)

func TestTokenMarshalsStandardNames(t *testing.T) {
	tok := oauth.Token{
		AccessToken: "invented-access", RefreshToken: "invented-refresh", TokenType: "Bearer", Scope: "read",
		ExpiresAt: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC),
		// A standard name in Extra must not override or resurrect a field.
		Extra: map[string]any{"id_token": "invented-id", "access_token": "stale", "scope": "stale", "expires_in": 5},
	}
	data, err := json.Marshal(tok)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"access_token":"invented-access","credkit_expires_at":"2027-01-02T03:04:05Z","id_token":"invented-id","refresh_token":"invented-refresh","scope":"read","token_type":"Bearer"}`
	if string(data) != want {
		t.Errorf("marshal = %s", data)
	}
	if _, leaked := tok.Extra["credkit_expires_at"]; leaked || len(tok.Extra) != 4 {
		t.Error("marshal changed the caller's Extra")
	}
	empty, err := json.Marshal(oauth.Token{})
	if err != nil || string(empty) != `{}` {
		t.Errorf("zero token = %s, %v", empty, err)
	}
}

func TestTokenServerExpiryWinsOverSavedExpiry(t *testing.T) {
	var tok oauth.Token
	before := time.Now()
	if err := json.Unmarshal([]byte(`{"access_token":"a","expires_in":60,"credkit_expires_at":"2001-01-01T00:00:00Z"}`), &tok); err != nil {
		t.Fatal(err)
	}
	if tok.ExpiresAt.Before(before.Add(time.Minute)) || tok.Extra != nil {
		t.Errorf("ExpiresAt=%v Extra=%v", tok.ExpiresAt, tok.Extra)
	}
}

// Marshaling writes the secrets so a token can be saved; logging must not.
func TestTokenLogsRedacted(t *testing.T) {
	tok := oauth.Token{AccessToken: "invented-access", RefreshToken: "invented-refresh", Extra: map[string]any{"id_token": "invented-id"}}
	var logs bytes.Buffer
	for _, handler := range []slog.Handler{slog.NewJSONHandler(&logs, nil), slog.NewTextHandler(&logs, nil)} {
		slog.New(handler).Info("x", "value", tok, "pointer", &tok)
	}
	if strings.Contains(logs.String(), "invented") {
		t.Errorf("slog output carries a secret: %s", logs.String())
	}
}
