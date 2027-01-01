package audit_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/albertocavalcante/credkit/audit"
)

// A crash or a full disk can leave half a line. The next entry must not join it.
func TestEntryAfterACutOffLineIsKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	logger := audit.NewLogger(path)
	log := func(action string) {
		t.Helper()
		if err := logger.Log(audit.Entry{Action: action}); err != nil {
			t.Fatal(err)
		}
	}
	log("one")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"ts":"2027-01-01T00:00:00Z","act`); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	log("revoke")
	log("three")

	entries, err := logger.Query(time.Time{}, "")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Action)
	}
	if len(got) != 3 || got[0] != "one" || got[1] != "revoke" || got[2] != "three" {
		t.Fatalf("actions = %v", got)
	}
}
