package review

import (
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
