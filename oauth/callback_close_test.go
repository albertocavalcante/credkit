package oauth_test

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/albertocavalcante/credkit/oauth"
)

// Browsers open spare connections and send nothing on them. Shutdown alone
// waits about five seconds before it treats them as idle.
func TestCallbackCloseWithSpareConnection(t *testing.T) {
	cb, err := oauth.StartCallbackServer(oauth.CallbackOptions{})
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(cb.RedirectURL())
	if err != nil {
		t.Fatal(err)
	}
	spare, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer spare.Close()
	resp, err := http.Get(cb.RedirectURL() + "?code=invented&state=s")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	start := time.Now()
	if err := cb.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Errorf("Close took %v", elapsed)
	}
	if err := cb.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
	// The spare connection is closed, not left to the server.
	if err := spare.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var netErr net.Error
	if _, err := spare.Read(make([]byte, 1)); err == nil || (errors.As(err, &netErr) && netErr.Timeout()) {
		t.Errorf("spare connection still open: %v", err)
	}
}
