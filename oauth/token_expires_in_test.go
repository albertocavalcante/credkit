package oauth_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/albertocavalcante/credkit/oauth"
)

// Providers send expires_in as a string or a decimal. Refusing it throws away a
// token that was already issued, with its rotated refresh token.
func TestTokenAcceptsExpiresInForms(t *testing.T) {
	for _, raw := range []string{`3600`, `"3600"`, `3600.0`, `3.6e3`, `"3.6e3"`, `3600.9`, `" 3600 "`, `"+3600"`, `"03600"`} {
		var tok oauth.Token
		before := time.Now()
		if err := json.Unmarshal([]byte(`{"access_token":"invented","expires_in":`+raw+`}`), &tok); err != nil {
			t.Errorf("%s: %v", raw, err)
			continue
		}
		if tok.ExpiresAt.Before(before.Add(time.Hour)) || tok.ExpiresAt.After(time.Now().Add(time.Hour)) || tok.Extra != nil {
			t.Errorf("%s: ExpiresAt in %v, Extra=%v", raw, time.Until(tok.ExpiresAt), tok.Extra)
		}
	}
	for _, raw := range []string{`null`, `0`, `-5`, `"-5"`, `-1e300`, `"-1e1000"`, `""`, `"  "`, `-1e-1000`, `"0.0e5"`} {
		var tok oauth.Token
		if err := json.Unmarshal([]byte(`{"access_token":"invented","expires_in":`+raw+`}`), &tok); err != nil || !tok.ExpiresAt.IsZero() {
			t.Errorf("%s: ExpiresAt=%v err=%v, want no expiry", raw, tok.ExpiresAt, err)
		}
	}
	for _, raw := range []string{`9223372036854775807`, `"9223372036854775807"`, `1e30`, `1e1000`, `-1e1000`, `"1.2.3"`, `"1_000"`, `"soon"`, `"Inf"`, `"NaN"`, `"0x10"`, `true`, `{}`, `[1]`} {
		tok := oauth.Token{AccessToken: "old"}
		if err := json.Unmarshal([]byte(`{"access_token":"invented","expires_in":`+raw+`}`), &tok); err == nil || tok.AccessToken != "old" {
			t.Errorf("%s: err=%v, want refusal that leaves the token alone", raw, err)
		}
	}
}

func TestTokenExpiresInLimits(t *testing.T) {
	for raw, want := range map[string]time.Duration{`0.5`: time.Second, `1e-1000`: time.Second, `9223372036`: 9223372036 * time.Second} {
		var tok oauth.Token
		before := time.Now()
		if err := json.Unmarshal([]byte(`{"access_token":"invented","expires_in":`+raw+`}`), &tok); err != nil {
			t.Errorf("%s: %v", raw, err)
			continue
		}
		if tok.ExpiresAt.Before(before.Add(want)) || tok.ExpiresAt.After(time.Now().Add(want)) {
			t.Errorf("%s: ExpiresAt = %v", raw, tok.ExpiresAt)
		}
	}
}

// An out-of-range literal must not reach the extras decode, which quotes it.
func TestTokenExpiresInOutOfRangeErrorDoesNotQuoteTheValue(t *testing.T) {
	var tok oauth.Token
	err := json.Unmarshal([]byte(`{"access_token":"a","expires_in":-1e1000}`), &tok)
	if err == nil || strings.Contains(err.Error(), "1e1000") {
		t.Errorf("err = %v", err)
	}
}

// A malformed response can put token material in any field.
func TestTokenExpiresInErrorDoesNotQuoteTheValue(t *testing.T) {
	var tok oauth.Token
	err := json.Unmarshal([]byte(`{"access_token":"a","expires_in":"invented-marker"}`), &tok)
	if err == nil || strings.Contains(err.Error(), "invented-marker") {
		t.Errorf("err = %v", err)
	}
}
