package sts_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/albertocavalcante/credkit/sts"
	"github.com/albertocavalcante/credkit/token"
)

func TestRotateRemovesLedgerEntryByProviderAndID(t *testing.T) {
	ledger := token.NewLedger(filepath.Join(privateTestDir(t), "ledger.json"))
	for _, entry := range []token.Metadata{
		{Provider: "test", Name: "production", ID: "old-id"},
		{Provider: "test", Name: "old-id", ID: "keep-id"},
		{Provider: "other", Name: "production", ID: "old-id"},
	} {
		if err := ledger.Record(&entry); err != nil {
			t.Fatal(err)
		}
	}
	provider := newMockProvider()
	if _, err := sts.Rotate(context.Background(), provider, "old-id", &sts.IssueRequest{Name: "replacement"}, sts.WithLedger(ledger)); err != nil {
		t.Fatal(err)
	}
	entries, err := ledger.List("")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, entry := range entries {
		found[entry.Provider+"/"+entry.ID] = true
	}
	if len(entries) != 3 || found["test/old-id"] || !found["test/new-id"] || !found["test/keep-id"] || !found["other/old-id"] {
		t.Fatalf("rotation removed entries by name rather than provider+ID: %+v", entries)
	}
}

// An entry recorded without an ID cannot be matched, and must not be reported
// as removed: it stays in the ledger and keeps asking to be rotated.
func TestRotateReportsWhetherTheOldEntryWasRemoved(t *testing.T) {
	for name, tc := range map[string]struct {
		old  token.Metadata
		want bool
	}{
		"with ID":    {token.Metadata{Provider: "test", Name: "old", ID: "old-id"}, true},
		"without ID": {token.Metadata{Provider: "test", Name: "old"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			ledger := token.NewLedger(filepath.Join(privateTestDir(t), "ledger.json"))
			if err := ledger.Record(&tc.old); err != nil {
				t.Fatal(err)
			}
			result, err := sts.Rotate(t.Context(), newMockProvider(), "old-id", &sts.IssueRequest{Name: "replacement"}, sts.WithLedger(ledger))
			if err != nil {
				t.Fatal(err)
			}
			if result.OldLedgerRemoved != tc.want {
				t.Errorf("OldLedgerRemoved = %v, want %v", result.OldLedgerRemoved, tc.want)
			}
			// The replacement is recorded; the old entry stays only if unmatched.
			entries, err := ledger.List("")
			if err != nil {
				t.Fatal(err)
			}
			if want := map[bool]int{true: 1, false: 2}[tc.want]; len(entries) != want {
				t.Errorf("entries = %d, want %d", len(entries), want)
			}
		})
	}
}
