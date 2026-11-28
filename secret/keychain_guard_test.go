package secret

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKeychainStorePutRefusesOversizedCommandLine(t *testing.T) {
	key := Key{Service: "example.com", Account: "blob"}
	prefix := len("add-generic-password -a \"blob\" -s \"example.com\" -D " + encodedKind + " -U -w b64:\n")
	// Raw bytes n encode to 4*ceil(n/3) base64 characters.
	fits := (maxCommandLine - prefix) / 4 * 3
	cases := []struct {
		name    string
		size    int
		wantErr error
	}{
		{"just over", fits + 3, ErrValueTooLarge},
		{"far over", 100_000, ErrValueTooLarge},
		{"at limit", fits, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CREDKIT_KEYCHAIN_HELPER", "count-spawns")
			marker := filepath.Join(t.TempDir(), "spawned")
			t.Setenv("CREDKIT_KEYCHAIN_SPAWN_MARKER", marker)
			backend := KeychainStore{ExecutablePath: os.Args[0], CommandContext: keychainHelperCommand}
			err := backend.Put(t.Context(), key, []byte(strings.Repeat("x", tc.size)))
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Put() error = %v, want %v", err, tc.wantErr)
				}
				if _, statErr := os.Stat(marker); statErr == nil {
					t.Fatal("security was spawned despite the oversized value")
				}
				return
			}
			if errors.Is(err, ErrValueTooLarge) {
				t.Fatalf("Put() refused a value at the limit: %v", err)
			}
			if _, statErr := os.Stat(marker); statErr != nil {
				t.Fatalf("security was not spawned for a value at the limit: %v", statErr)
			}
		})
	}
}

func TestMinimalEnvDropsUnrelatedVariables(t *testing.T) {
	t.Setenv("HOME", "/home/example")
	t.Setenv("CREDKIT_UNRELATED_TOKEN", "do-not-inherit")
	got := strings.Join(minimalEnv(), "\n")
	if strings.Contains(got, "do-not-inherit") || !strings.Contains(got, "HOME=/home/example") {
		t.Fatalf("minimalEnv() = %q", got)
	}
}
