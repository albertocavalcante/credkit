package oauth

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Token is an OAuth 2.0 token returned by an authorization server.
//
// Extra preserves provider-specific fields (e.g. "id_token" for OIDC,
// vendor-specific claims) that the standard fields do not model. Callers
// can extract these as needed for provider adapters.
//
// Marshaling a Token to JSON writes the access and refresh tokens, so that it
// can be saved (for example through lease.JSONCodec). Marshal it only into
// protected storage. log/slog prints a Token as redacted; a struct that holds
// one is encoded by a JSON log handler with the secrets in it. Do not embed
// Token in a struct: its MarshalJSON would be promoted and drop the other
// fields.
type Token struct {
	AccessToken  string         `json:"-"`
	RefreshToken string         `json:"-"`
	TokenType    string         `json:"-"`
	Scope        string         `json:"-"`
	ExpiresAt    time.Time      `json:"-"`
	Extra        map[string]any `json:"-"`
}

// Expired reports whether the access token's known expiry is in the past.
// A zero ExpiresAt is treated as "no known expiry" and reports false; the
// authorization server is the source of truth in that case.
func (t *Token) Expired() bool {
	if t.ExpiresAt.IsZero() {
		return false
	}
	return time.Now().After(t.ExpiresAt)
}

// savedExpiryKey holds ExpiresAt in a marshaled Token. It is not a standard
// name: providers use "expires_at" with their own formats, which stay in Extra.
const savedExpiryKey = "credkit_expires_at"

// LogValue implements slog.LogValuer so a logged Token shows no secrets.
func (Token) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// MarshalJSON writes the standard field names, Extra and the absolute expiry,
// in a form UnmarshalJSON reads back. It includes the secrets. A standard name
// in Extra is ignored in favor of the field.
func (t Token) MarshalJSON() ([]byte, error) {
	out := make(map[string]any, len(t.Extra)+5)
	maps.Copy(out, t.Extra)
	deleteStandard(out)
	for k, v := range map[string]string{"access_token": t.AccessToken, paramRefreshToken: t.RefreshToken, "token_type": t.TokenType, "scope": t.Scope} {
		if v != "" {
			out[k] = v
		}
	}
	if !t.ExpiresAt.IsZero() {
		out[savedExpiryKey] = t.ExpiresAt
	}
	data, err := json.Marshal(out)
	if err != nil {
		return nil, fmt.Errorf("oauth: marshal token: %w", err)
	}
	return data, nil
}

// standardKeys are the JSON names that fields hold, so they never stay in Extra.
var standardKeys = []string{"access_token", paramRefreshToken, "token_type", "scope", "expires_in", savedExpiryKey}

// deleteStandard drops the standard names from extra. It ignores case, as
// encoding/json does when it fills the fields from them.
func deleteStandard(extra map[string]any) {
	maps.DeleteFunc(extra, func(name string, _ any) bool {
		return slices.ContainsFunc(standardKeys, func(k string) bool { return strings.EqualFold(k, name) })
	})
}

// lifetime is expires_in in whole seconds. RFC 6749 says it is a number, but
// some providers send a string or a decimal. A fraction is dropped, except that
// a positive value under a second counts as one. An empty string means the
// expiry is unknown.
type lifetime int64

// maxLifetime is the longest lifetime a time.Duration holds.
const maxLifetime = math.MaxInt64 / int64(time.Second)

// UnmarshalJSON never quotes the value, which the server chose, in an error.
func (l *lifetime) UnmarshalJSON(data []byte) error {
	text := string(data)
	if text == "null" {
		return nil
	}
	notANumber := errors.New("expires_in is not a number")
	quoted := strings.HasPrefix(text, `"`)
	if quoted {
		if json.Unmarshal(data, &text) != nil {
			return notANumber
		}
		if text = strings.TrimSpace(text); text == "" {
			*l = 0
			return nil
		}
	}
	// ParseFloat also reads hexadecimal, "Inf" and "NaN".
	if strings.Trim(text, "0123456789+-.eE") != "" {
		return notANumber
	}
	// A number too large for float64 parses as an infinity, and one too small
	// as zero.
	seconds, err := strconv.ParseFloat(text, 64)
	mantissa, _, _ := strings.Cut(strings.ToLower(text), "e")
	switch {
	case errors.Is(err, strconv.ErrSyntax) || !quoted && math.IsInf(seconds, -1):
		return notANumber
	case seconds > float64(maxLifetime):
		return errors.New("expires_in exceeds supported duration")
	case seconds < 0 || strings.HasPrefix(mantissa, "-") || !strings.ContainsAny(mantissa, "123456789"):
		*l = 0
	default:
		// Less than a second must not become "no known expiry".
		*l = max(lifetime(seconds), 1)
	}
	return nil
}

// tokenWire is the JSON shape per RFC 6749 §5.1. Used for both parse and
// the public Token.Extra population. ExpiresIn is relative-seconds; we
// convert to absolute ExpiresAt at parse time. SavedExpiry comes only from
// MarshalJSON, and ExpiresIn wins over it.
type tokenWire struct {
	AccessToken  string   `json:"access_token"`
	RefreshToken string   `json:"refresh_token"`
	TokenType    string   `json:"token_type"`
	Scope        string   `json:"scope"`
	ExpiresIn    lifetime `json:"expires_in"`

	SavedExpiry time.Time `json:"credkit_expires_at"`
}

// UnmarshalJSON parses a standard OAuth 2.0 token response and preserves
// any non-standard fields in Extra. Called by encoding/json automatically;
// also used directly by Exchange/Refresh. Successful parsing replaces the
// previous value, including derived expiry and Extra fields; failure leaves it intact.
func (t *Token) UnmarshalJSON(data []byte) error {
	var wire tokenWire
	if err := json.Unmarshal(data, &wire); err != nil {
		return fmt.Errorf("oauth: unmarshal token: %w", err)
	}
	var all map[string]any
	if err := json.Unmarshal(data, &all); err != nil {
		return fmt.Errorf("oauth: unmarshal token extras: %w", err)
	}
	deleteStandard(all)
	parsed := Token{AccessToken: wire.AccessToken, RefreshToken: wire.RefreshToken, TokenType: wire.TokenType, Scope: wire.Scope}
	parsed.ExpiresAt = wire.SavedExpiry
	if wire.ExpiresIn > 0 {
		parsed.ExpiresAt = time.Now().Add(time.Duration(wire.ExpiresIn) * time.Second)
	}
	if len(all) > 0 {
		parsed.Extra = all
	}
	*t = parsed
	return nil
}

// TokenError is a structured error returned by the authorization server.
// It implements RFC 6749 §5.2 (OAuth 2.0 error response) when the response
// body is parseable, and falls back to HTTPStatus + Body for non-compliant
// servers.
type TokenError struct {
	Code        string // RFC 6749 §5.2 error code (e.g. "invalid_grant")
	Description string // optional human-readable description
	URI         string // optional documentation URI
	HTTPStatus  int    // HTTP status code from the token endpoint
	Body        []byte // raw response body for diagnostics
}

func (e *TokenError) Error() string {
	switch {
	case e.Code != "" && e.Description != "":
		return fmt.Sprintf("oauth: token endpoint returned %s: %s", e.Code, e.Description)
	case e.Code != "":
		return fmt.Sprintf("oauth: token endpoint returned %s", e.Code)
	case e.HTTPStatus != 0:
		return fmt.Sprintf("oauth: token endpoint returned HTTP %d", e.HTTPStatus)
	default:
		return "oauth: token endpoint error"
	}
}
