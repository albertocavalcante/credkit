package oauth_test

import (
	"encoding/json"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/albertocavalcante/credkit/oauth"
)

// wireLifetime keeps expires_in as written, unquoted. As in Token, null leaves
// an earlier value alone.
type wireLifetime string

func (w *wireLifetime) UnmarshalJSON(data []byte) error {
	switch {
	case string(data) == "null":
		return nil
	case strings.HasPrefix(string(data), `"`):
		return json.Unmarshal(data, (*string)(w))
	}
	*w = wireLifetime(data)
	return nil
}

func FuzzTokenUnmarshal(f *testing.F) {
	for _, seed := range []string{`{}`, `null`, `{"access_token":"new"}`, `{"access_token":"new","expires_in":1,"custom":true}`, `{"expires_in":9223372036854775807}`, `{"expires_in":-1}`, `{"access_token":4}`, `{"custom":1e1000}`, `{"expires_in":"3600"}`, `{"expires_in":3.6e3}`, `{"expires_in":""}`, `{"expires_in":1e-1000}`, `{"expires_in":3600,"expires_in":null}`, `{"credkit_expires_at":"2027-01-02T03:04:05Z"}`, `{"credkit_expires_at":5}`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 64*1024 {
			t.Skip()
		}
		original := oauth.Token{AccessToken: "old", RefreshToken: "old-refresh", ExpiresAt: time.Unix(123, 0), Extra: map[string]any{"old": true}}
		expected := original
		expected.Extra = map[string]any{"old": true}
		got := original
		before := time.Now()
		err := json.Unmarshal([]byte(input), &got)
		after := time.Now()
		if err != nil {
			if !reflect.DeepEqual(got, expected) {
				t.Fatalf("failed decode changed receiver: %#v", got)
			}
			return
		}
		var wire struct {
			AccessToken string       `json:"access_token"`
			ExpiresIn   wireLifetime `json:"expires_in"`

			SavedExpiry time.Time `json:"credkit_expires_at"`
		}
		if err := json.Unmarshal([]byte(input), &wire); err != nil {
			t.Fatalf("successful token has invalid standard fields: %v", err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(input), &fields); err != nil {
			t.Fatal(err)
		}
		if _, supplied := fields["old"]; !supplied {
			if _, retained := got.Extra["old"]; retained {
				t.Fatal("successful decode retained an absent old extra field")
			}
		}
		if got.AccessToken != wire.AccessToken {
			t.Fatal("access token did not replace prior value")
		}
		// A positive value too small for float64 still counts as a lifetime.
		var seconds float64
		text := strings.TrimSpace(string(wire.ExpiresIn))
		if text != "" {
			seconds, _ = strconv.ParseFloat(text, 64)
			mantissa, _, _ := strings.Cut(strings.ToLower(text), "e")
			if seconds == 0 && !strings.HasPrefix(mantissa, "-") && strings.ContainsAny(mantissa, "123456789") {
				seconds = 1
			}
		}
		if seconds <= 0 {
			if !got.ExpiresAt.Equal(wire.SavedExpiry) {
				t.Fatal("unknown expiry retained prior expiry")
			}
		} else {
			d := time.Duration(max(int64(seconds), 1)) * time.Second
			if got.ExpiresAt.Before(before.Add(d)) || got.ExpiresAt.After(after.Add(d)) {
				t.Fatal("expiry outside decode interval")
			}
		}
		for _, key := range []string{"access_token", "refresh_token", "token_type", "scope", "expires_in"} {
			if _, ok := got.Extra[key]; ok {
				t.Fatalf("standard field %q leaked into extras", key)
			}
		}
	})
}

func FuzzAuthCodeURLReservedParameters(f *testing.F) {
	f.Add("state&scope=x", "client", "https://app.example/callback?a=b", "challenge", "openid")
	f.Add("", "", "", "", "")
	f.Add("\x00", "世界", "http://127.0.0.1:1234", "abc+/=", "a b")
	f.Fuzz(func(t *testing.T, state, clientID, redirect, challenge, scope string) {
		if len(state)+len(clientID)+len(redirect)+len(challenge)+len(scope) > 64*1024 {
			t.Skip()
		}
		q := url.Values{"client_id": {"old", "duplicate"}, "state": {"old", "duplicate"}, "scope": {"old"}, "code_challenge": {"old"}, "code_challenge_method": {"plain"}, "extra": {"keep"}}
		c := oauth.Config{AuthURL: "https://auth.example/authorize?" + q.Encode(), ClientID: clientID, RedirectURL: redirect}
		if scope != "" {
			c.Scopes = []string{scope}
		}
		got, err := c.AuthCodeURLChecked(state, oauth.PKCE{Challenge: challenge, Method: oauth.MethodS256})
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(got)
		if err != nil {
			t.Fatal(err)
		}
		values := u.Query()
		for key, want := range map[string]string{"response_type": "code", "client_id": clientID, "redirect_uri": redirect, "state": state, "extra": "keep"} {
			if len(values[key]) != 1 || values.Get(key) != want {
				t.Fatalf("%s = %q, want one %q", key, values[key], want)
			}
		}
		if values.Get("scope") != scope || (scope == "" && values.Has("scope")) {
			t.Fatal("stale or altered scope")
		}
		if challenge == "" {
			if values.Has("code_challenge") || values.Has("code_challenge_method") {
				t.Fatal("stale PKCE parameters")
			}
		} else if len(values["code_challenge"]) != 1 || values.Get("code_challenge") != challenge || values.Get("code_challenge_method") != "S256" {
			t.Fatal("ambiguous PKCE parameters")
		}
	})
}
