package review

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestStoreAddExactPersistsAndMatchesFileRule(t *testing.T) {
	path := filepath.Join(t.TempDir(), "event-silences.json")

	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}

	rule, err := store.AddExact("/usr/bin/curl", "file", "/tmp/secret.txt")
	if err != nil {
		t.Fatalf("AddExact() error: %v", err)
	}
	if rule.Executable != "/usr/bin/curl" {
		t.Fatalf("rule executable = %q, want %q", rule.Executable, "/usr/bin/curl")
	}

	reloaded, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore(reload) error: %v", err)
	}

	if !reloaded.IsSilenced("/usr/bin/curl", "file", "/tmp/secret.txt") {
		t.Fatal("expected persisted exact file rule to match")
	}
	if reloaded.IsSilenced("/usr/bin/curl", "file", "/tmp/other.txt") {
		t.Fatal("expected exact file rule to not match different file")
	}
}

func TestStoreNormalizesNetworkResources(t *testing.T) {
	path := filepath.Join(t.TempDir(), "event-silences.json")

	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}

	if _, err := store.AddExact("/usr/bin/curl", "network", "API.OpenAI.com:443"); err != nil {
		t.Fatalf("AddExact() error: %v", err)
	}

	if !store.IsSilenced("/usr/bin/curl", "network", "api.openai.com:443") {
		t.Fatal("expected exact network rule to match normalized host")
	}
	if store.IsSilenced("/usr/bin/curl", "network", "platform.openai.com:443") {
		t.Fatal("expected exact network rule to not match different host")
	}
}

func TestStoreListReturnsStableSortedRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "event-silences.json")

	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}

	second, err := store.AddExact("/usr/bin/python3", "network", "api.openai.com:443")
	if err != nil {
		t.Fatalf("AddExact(second) error: %v", err)
	}
	time.Sleep(time.Millisecond)
	first, err := store.AddExact("/usr/bin/curl", "file", "/tmp/secret.txt")
	if err != nil {
		t.Fatalf("AddExact(first) error: %v", err)
	}

	got := store.List()
	want := []SilenceRule{first, second}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("List() = %+v, want %+v", got, want)
	}
}

func TestStoreRemoveDeletesRuleByID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "event-silences.json")

	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}

	rule, err := store.AddExact("/usr/bin/curl", "file", "/tmp/secret.txt")
	if err != nil {
		t.Fatalf("AddExact() error: %v", err)
	}

	if err := store.Remove(rule.ID); err != nil {
		t.Fatalf("Remove() error: %v", err)
	}

	if got := store.List(); len(got) != 0 {
		t.Fatalf("List() length = %d, want 0", len(got))
	}
	if store.IsSilenced("/usr/bin/curl", "file", "/tmp/secret.txt") {
		t.Fatal("expected rule to be removed")
	}
}

func TestStoreIPv6NormalizationReloadAndPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "event-silences.json")
	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}

	rule, err := store.AddExact("/usr/bin/curl", "network", "[2001:0db8::1]:443")
	if err != nil {
		t.Fatalf("AddExact(IPv6) error: %v", err)
	}
	if rule.ResourceValue != "[2001:db8::1]:443" {
		t.Fatalf("ResourceValue = %q, want [2001:db8::1]:443", rule.ResourceValue)
	}
	if !store.IsSilenced("/usr/bin/curl", "network", "[2001:db8::1]:443") {
		t.Fatal("expected canonical IPv6 to match")
	}
	if !store.IsSilenced("/usr/bin/curl", "network", "[2001:0db8:0000::1]:443") {
		t.Fatal("expected non-canonical IPv6 to match")
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Fatalf("event-silences.json permissions = %04o, want 0600", perm)
	}

	reloaded, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore(reload) error: %v", err)
	}
	if !reloaded.IsSilenced("/usr/bin/curl", "network", "[2001:db8::1]:443") {
		t.Fatal("expected reloaded store to keep IPv6 silence rule")
	}
}

func TestStorePipeCharactersDoNotCollide(t *testing.T) {
	path := filepath.Join(t.TempDir(), "event-silences.json")
	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}

	r1, err := store.AddExact("/usr/bin/a|b", "file", "/tmp/c")
	if err != nil {
		t.Fatalf("AddExact(1) error: %v", err)
	}
	r2, err := store.AddExact("/usr/bin/a", "file", "b|/tmp/c")
	if err != nil {
		t.Fatalf("AddExact(2) error: %v", err)
	}
	if r1.ID == r2.ID {
		t.Fatalf("expected distinct keys for pipe-containing inputs, both got %q", r1.ID)
	}
	if len(store.List()) != 2 {
		t.Fatalf("expected 2 distinct rules, got %d", len(store.List()))
	}
}

func TestStoreLoadsCustomIDKeyedByNormalizedRuleKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "event-silences.json")
	raw := `[{"id":"legacy-custom-id","executable":"/usr/bin/curl","resource_type":"network","resource_value":"API.OpenAI.com:443"}]`
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	if !store.IsSilenced("/usr/bin/curl", "network", "api.openai.com:443") {
		t.Fatal("expected loaded rule with custom ID to match IsSilenced")
	}
	if err := store.Remove("legacy-custom-id"); err != nil {
		t.Fatalf("Remove(legacy-custom-id) error: %v", err)
	}
	if store.IsSilenced("/usr/bin/curl", "network", "api.openai.com:443") {
		t.Fatal("expected removed custom-ID rule to no longer be silenced")
	}
}

func TestStoreRollsBackOnSaveFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "event-silences.json")

	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	existing, err := store.AddExact("/usr/bin/curl", "file", "/tmp/keep")
	if err != nil {
		t.Fatalf("AddExact(initial) error: %v", err)
	}

	// Replace the file with a directory so atomic rename fails.
	if err := os.Remove(path); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}

	if _, err := store.AddExact("/usr/bin/wget", "file", "/tmp/fail"); err == nil {
		t.Fatal("expected AddExact to fail when target path is a directory")
	}
	if store.IsSilenced("/usr/bin/wget", "file", "/tmp/fail") {
		t.Fatal("expected failed AddExact to roll back in-memory state")
	}

	if err := store.Remove(existing.ID); err == nil {
		t.Fatal("expected Remove to fail when target path is a directory")
	}
	if !store.IsSilenced("/usr/bin/curl", "file", "/tmp/keep") {
		t.Fatal("expected failed Remove to roll back in-memory state")
	}
}
