package custody

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func clearCustodyEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"BACKEND", "FILE", "KEY_FILE", "CREATE", "PASSPHRASE_FILE", "1PASSWORD_REFERENCE", "ALLOW_UNSEALED"} {
		t.Setenv("CHUVAR_CUSTODY_"+name, "")
	}
}

func TestMasterKeyBackend_RefusesWhatItShould(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"nothing configured", nil, "CHUVAR_CUSTODY_BACKEND is not set"},
		{"plaintext file without the override", map[string]string{
			"CHUVAR_CUSTODY_BACKEND": "file",
		}, "set CHUVAR_CUSTODY_ALLOW_UNSEALED=1"},
		{"passphrase stored beside the key", map[string]string{
			"CHUVAR_CUSTODY_BACKEND":         "age",
			"CHUVAR_CUSTODY_FILE":            "/nonexistent/master.age",
			"CHUVAR_CUSTODY_PASSPHRASE_FILE": "/nonexistent/passphrase",
		}, "set CHUVAR_CUSTODY_ALLOW_UNSEALED=1"},
		{"age must not fall back to the plaintext key's path", map[string]string{
			"CHUVAR_CUSTODY_BACKEND": "age",
		}, "requires CHUVAR_CUSTODY_FILE"},
		{"the old variable is refused, not ignored", map[string]string{
			"CHUVAR_CUSTODY_BACKEND":        "file",
			"CHUVAR_CUSTODY_ALLOW_UNSEALED": "1",
			"CHUVAR_CUSTODY_KEY_FILE":       "/somewhere/master.key",
		}, "CHUVAR_CUSTODY_KEY_FILE is no longer read"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearCustodyEnv(t)
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			_, err := MasterKeyBackend(MasterKeyPrefix)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("MasterKeyBackend(MasterKeyPrefix) error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestMasterKeyBackend_AcceptsASealedBackend(t *testing.T) {
	clearCustodyEnv(t)
	t.Setenv("CHUVAR_CUSTODY_BACKEND", "1password")
	t.Setenv("CHUVAR_CUSTODY_1PASSWORD_REFERENCE", "op://vault/item/field")
	b, err := MasterKeyBackend(MasterKeyPrefix)
	if err != nil {
		t.Fatalf("MasterKeyBackend(MasterKeyPrefix) error = %v", err)
	}
	if b.Name() != "1password" || !b.Sealed() {
		t.Errorf("backend = %s, sealed %v; want 1password, true", b.Name(), b.Sealed())
	}
}

// vault replace-keys warns about a key that was there already, so it must not take one
// for new.
func TestHasKey(t *testing.T) {
	missing, there := filepath.Join(t.TempDir(), "missing"), filepath.Join(t.TempDir(), "there")
	if err := os.WriteFile(there, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for backend, want := range map[Backend]bool{
		&FileBackend{Path: missing}: false, &FileBackend{Path: there}: true,
		&AgeBackend{Path: missing}: false, &AgeBackend{Path: there}: true,
		&OnePasswordBackend{}: true,
	} {
		if got := hasKey(backend); got != want {
			t.Errorf("hasKey(%#v) = %v, want %v", backend, got, want)
		}
	}
}
