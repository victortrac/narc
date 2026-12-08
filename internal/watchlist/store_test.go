package watchlist

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestNewStore_CreatesDefaultWhenFileMissing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "watchlist.yaml")

	s, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	wl := s.Get()
	if len(wl.Files) == 0 {
		t.Fatal("expected default file entries, got none")
	}
	if len(wl.Network) == 0 {
		t.Fatal("expected default network entries, got none")
	}

	// File should have been created
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("file not created: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Errorf("expected permissions 0600, got %04o", perm)
	}
}

func TestNewStore_LoadsExistingYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "watchlist.yaml")

	content := `files:
  - id: abc123
    path: /tmp/test
network:
  - id: def456
    destination: example.com:443
`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	s, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	wl := s.Get()
	if len(wl.Files) != 1 {
		t.Fatalf("expected 1 file entry, got %d", len(wl.Files))
	}
	if wl.Files[0].ID != "abc123" {
		t.Errorf("expected ID abc123, got %s", wl.Files[0].ID)
	}
	if wl.Files[0].Path != "/tmp/test" {
		t.Errorf("expected path /tmp/test, got %s", wl.Files[0].Path)
	}
	if len(wl.Network) != 1 {
		t.Fatalf("expected 1 network entry, got %d", len(wl.Network))
	}
	if wl.Network[0].Destination != "example.com:443" {
		t.Errorf("expected destination example.com:443, got %s", wl.Network[0].Destination)
	}
}

func TestNewStore_AutoGeneratesIDsAndPersists(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "watchlist.yaml")

	// Write YAML without IDs
	content := `files:
  - path: /tmp/test1
  - path: /tmp/test2
network:
  - destination: example.com:443
`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	s, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	wl := s.Get()
	for i, f := range wl.Files {
		if f.ID == "" {
			t.Errorf("file entry %d has empty ID", i)
		}
	}
	for i, n := range wl.Network {
		if n.ID == "" {
			t.Errorf("network entry %d has empty ID", i)
		}
	}

	// Reload from file and verify IDs were persisted
	s2, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore reload: %v", err)
	}
	wl2 := s2.Get()

	if len(wl2.Files) != len(wl.Files) {
		t.Fatalf("reload: file count mismatch")
	}
	for i := range wl.Files {
		if wl2.Files[i].ID != wl.Files[i].ID {
			t.Errorf("file %d: ID not persisted: %s vs %s", i, wl2.Files[i].ID, wl.Files[i].ID)
		}
	}
}

func TestNewStore_AutoGeneratesRuleIDs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "watchlist.yaml")

	content := `files:
  - path: /tmp/test
    rules:
      - executable: /usr/bin/cat
        decision: allow
`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	s, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	wl := s.Get()
	if wl.Files[0].Rules[0].ID == "" {
		t.Error("rule ID should have been auto-generated")
	}
}

func TestGetText_ReturnsNonEmptyYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "watchlist.yaml")

	s, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	text, err := s.GetText()
	if err != nil {
		t.Fatalf("GetText: %v", err)
	}
	if text == "" {
		t.Fatal("GetText returned empty string")
	}
	if !strings.Contains(text, "files:") {
		t.Error("GetText output should contain 'files:'")
	}

	// Should be valid YAML
	var wl Watchlist
	if err := yaml.Unmarshal([]byte(text), &wl); err != nil {
		t.Fatalf("GetText returned invalid YAML: %v", err)
	}
}

func TestSaveText_ParsesAndSaves(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "watchlist.yaml")

	s, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	newYAML := `files:
  - path: /etc/passwd
network:
  - destination: newhost.com:8080
`
	if err := s.SaveText(newYAML); err != nil {
		t.Fatalf("SaveText: %v", err)
	}

	wl := s.Get()
	if len(wl.Files) != 1 {
		t.Fatalf("expected 1 file, got %d", len(wl.Files))
	}
	if wl.Files[0].Path != "/etc/passwd" {
		t.Errorf("expected /etc/passwd, got %s", wl.Files[0].Path)
	}
	if len(wl.Network) != 1 {
		t.Fatalf("expected 1 network entry, got %d", len(wl.Network))
	}
	if wl.Network[0].Destination != "newhost.com:8080" {
		t.Errorf("expected newhost.com:8080, got %s", wl.Network[0].Destination)
	}

	// IDs should have been generated
	if wl.Files[0].ID == "" {
		t.Error("expected auto-generated ID for file entry")
	}
	if wl.Network[0].ID == "" {
		t.Error("expected auto-generated ID for network entry")
	}
}

func TestSaveText_RejectsInvalidYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "watchlist.yaml")

	s, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	err = s.SaveText("{{invalid yaml")
	if err == nil {
		t.Fatal("expected error for invalid YAML")
	}
}

func TestSave_PersistsWatchlist(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "watchlist.yaml")

	s, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	wl := Watchlist{
		Files: []WatchlistEntry{
			{ID: "custom1", Path: "/custom/path"},
		},
	}
	if err := s.Save(wl); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got := s.Get()
	if len(got.Files) != 1 || got.Files[0].Path != "/custom/path" {
		t.Error("Save did not persist correctly")
	}

	// Reload from disk
	s2, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore reload: %v", err)
	}
	got2 := s2.Get()
	if len(got2.Files) != 1 || got2.Files[0].ID != "custom1" {
		t.Error("Save did not persist to disk correctly")
	}
}

func TestReload_PicksUpExternalFileChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "watchlist.yaml")

	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := store.Save(Watchlist{
		Network: []WatchlistEntry{{Destination: "github.com:443"}},
	}); err != nil {
		t.Fatalf("Save(initial): %v", err)
	}

	external, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore external: %v", err)
	}
	entry, _, err := external.FindOrCreateEntry("network", "", "github.com:443")
	if err != nil {
		t.Fatalf("FindOrCreateEntry: %v", err)
	}
	if _, err := external.AddRule("network", entry.ID, Rule{
		Executable: "*",
		Decision:   "deny",
	}); err != nil {
		t.Fatalf("AddRule: %v", err)
	}

	if err := store.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	rule, found := store.LookupRule("/opt/brave-bin/brave", "network", "github.com:443")
	if !found {
		t.Fatal("expected Reload to pick up external wildcard deny rule")
	}
	if rule.Decision != "deny" {
		t.Fatalf("LookupRule().Decision = %q, want %q", rule.Decision, "deny")
	}
}

func TestGet_ReturnsCopy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "watchlist.yaml")

	s, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	wl1 := s.Get()
	wl1.Files = nil // mutate the copy

	wl2 := s.Get()
	if len(wl2.Files) == 0 {
		t.Error("Get should return a copy; mutation should not affect store")
	}
}

func TestDefaultWatchlist(t *testing.T) {
	wl := DefaultWatchlist()
	if len(wl.Files) < 180 {
		t.Errorf("expected comprehensive default file entries, got %d", len(wl.Files))
	}
	if len(wl.Network) < 25 {
		t.Errorf("expected expanded default network entries, got %d", len(wl.Network))
	}

	fileSet := make(map[string]struct{}, len(wl.Files))
	for _, f := range wl.Files {
		if f.Path == "" {
			t.Errorf("empty default file entry")
		}
		if _, dup := fileSet[f.Path]; dup {
			t.Errorf("duplicate default file entry: %s", f.Path)
		}
		fileSet[f.Path] = struct{}{}
	}
	for _, required := range []string{
		"~/.ssh/**",
		"~/.gnupg/private-keys-v1.d/**",
		"~/.aws/sso/cache/**",
		"~/.config/gcloud/credentials.db",
		"~/.kube/**",
		"~/.npmrc",
		"~/.cargo/credentials.toml",
		"~/.claude/.credentials.json",
		"~/.cache/huggingface/token",
		"~/.bitcoin/wallets/**",
		"~/.foundry/keystores/**",
		"~/.config/google-chrome/*/Local Extension Settings/**",
		"~/.config/google-chrome/*/Network/Cookies",
		"~/.config/google-chrome/Local State",
		"~/.mozilla/firefox/*/cookies.sqlite",
		"~/.mozilla/firefox/*/key4.db",
		"~/.local/share/TelegramDesktop/tdata/**",
		"~/.local/share/fish/fish_history",
		"~/**/.env",
		"~/**/.env.*",
		"~/**/*.tfvars",
		"~/**/terraform.tfstate",
		"~/**/*.kdbx",
	} {
		if _, ok := fileSet[required]; !ok {
			t.Errorf("missing required default file entry %q", required)
		}
	}

	netSet := make(map[string]struct{}, len(wl.Network))
	for _, n := range wl.Network {
		if n.Destination == "" {
			t.Errorf("empty default network entry")
		}
		if _, dup := netSet[n.Destination]; dup {
			t.Errorf("duplicate default network entry: %s", n.Destination)
		}
		netSet[n.Destination] = struct{}{}
	}
	for _, required := range []string{
		"github.com:443",
		"gist.github.com:443",
		"raw.githubusercontent.com:443",
		"api.anthropic.com:443",
		"pastebin.com:443",
		"discord.com:443",
		"api.telegram.org:443",
		"hooks.slack.com:443",
		"webhook.site:443",
		"transfer.sh:443",
		"0x0.st:443",
	} {
		if _, ok := netSet[required]; !ok {
			t.Errorf("missing required default network entry %q", required)
		}
	}

	if len(wl.Executables) < 20 {
		t.Errorf("expected default executable taint exemptions, got %d", len(wl.Executables))
	}
	exeSet := make(map[string]struct{}, len(wl.Executables))
	for _, e := range wl.Executables {
		if e.Path == "" {
			t.Errorf("empty default executable entry")
		}
		if _, dup := exeSet[e.Path]; dup {
			t.Errorf("duplicate default executable entry: %s", e.Path)
		}
		exeSet[e.Path] = struct{}{}
		if len(e.Rules) == 0 {
			t.Errorf("default executable %q has no rules", e.Path)
		}
		for _, r := range e.Rules {
			if r.Type != "file" || r.Decision != "allow" || !r.NoTaint {
				t.Errorf("default executable %q rule %+v expected file allow no_taint", e.Path, r)
			}
		}
	}
	for _, required := range []string{
		"/bin/bash",
		"/usr/bin/gnome-keyring-daemon",
		"/opt/google/chrome/chrome",
		"/usr/lib/firefox/firefox",
		"/usr/bin/telegram-desktop",
	} {
		if _, ok := exeSet[required]; !ok {
			t.Errorf("missing required default executable entry %q", required)
		}
	}
}

// --- CRUD Tests ---

func newTestStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "watchlist.yaml")
	// Start with a minimal watchlist so defaults don't interfere
	content := `files:
  - id: f1
    path: /tmp/existing
    rules:
      - id: r1
        executable: /usr/bin/cat
        decision: allow
network:
  - id: n1
    destination: example.com:443
executables: []
`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	return s
}

func TestAddEntry_ValidSections(t *testing.T) {
	s := newTestStore(t)

	// Add to files
	entry, err := s.AddEntry("files", WatchlistEntry{Path: "/tmp/new"})
	if err != nil {
		t.Fatalf("AddEntry files: %v", err)
	}
	if entry.ID == "" {
		t.Error("expected auto-generated ID")
	}
	if entry.Path != "/tmp/new" {
		t.Errorf("expected path /tmp/new, got %s", entry.Path)
	}
	wl := s.Get()
	if len(wl.Files) != 2 {
		t.Errorf("expected 2 file entries, got %d", len(wl.Files))
	}

	// Add to network
	entry, err = s.AddEntry("network", WatchlistEntry{Destination: "newhost.com:80"})
	if err != nil {
		t.Fatalf("AddEntry network: %v", err)
	}
	if entry.ID == "" {
		t.Error("expected auto-generated ID for network entry")
	}
	wl = s.Get()
	if len(wl.Network) != 2 {
		t.Errorf("expected 2 network entries, got %d", len(wl.Network))
	}

	// Add to executables
	entry, err = s.AddEntry("executables", WatchlistEntry{Path: "/usr/bin/curl"})
	if err != nil {
		t.Fatalf("AddEntry executables: %v", err)
	}
	if entry.ID == "" {
		t.Error("expected auto-generated ID for executable entry")
	}
	wl = s.Get()
	if len(wl.Executables) != 1 {
		t.Errorf("expected 1 executable entry, got %d", len(wl.Executables))
	}
}

func TestAddEntry_InvalidSection(t *testing.T) {
	s := newTestStore(t)

	_, err := s.AddEntry("bogus", WatchlistEntry{Path: "/tmp/x"})
	if err == nil {
		t.Fatal("expected error for invalid section")
	}
}

func TestRemoveEntry(t *testing.T) {
	s := newTestStore(t)

	// Remove existing
	err := s.RemoveEntry("files", "f1")
	if err != nil {
		t.Fatalf("RemoveEntry: %v", err)
	}
	wl := s.Get()
	if len(wl.Files) != 0 {
		t.Errorf("expected 0 file entries after removal, got %d", len(wl.Files))
	}

	// Remove non-existent
	err = s.RemoveEntry("files", "nonexistent")
	if err == nil {
		t.Fatal("expected error removing non-existent entry")
	}

	// Remove from invalid section
	err = s.RemoveEntry("bogus", "f1")
	if err == nil {
		t.Fatal("expected error for invalid section")
	}
}

func TestAddRule(t *testing.T) {
	s := newTestStore(t)

	rule, err := s.AddRule("files", "f1", Rule{Executable: "/usr/bin/vim", Decision: "deny"})
	if err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	if rule.ID == "" {
		t.Error("expected auto-generated rule ID")
	}
	if rule.Decision != "deny" {
		t.Errorf("expected decision deny, got %s", rule.Decision)
	}

	wl := s.Get()
	if len(wl.Files[0].Rules) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(wl.Files[0].Rules))
	}

	// Add to non-existent entry
	_, err = s.AddRule("files", "nonexistent", Rule{Decision: "allow"})
	if err == nil {
		t.Fatal("expected error adding rule to non-existent entry")
	}

	// Add to invalid section
	_, err = s.AddRule("bogus", "f1", Rule{Decision: "allow"})
	if err == nil {
		t.Fatal("expected error for invalid section")
	}
}

func TestAddRule_MergesDuplicateExecutable(t *testing.T) {
	s := newTestStore(t)

	// The test store already has r1: /usr/bin/cat → allow on entry f1.
	// Adding another rule for /usr/bin/cat should update the existing rule
	// rather than creating a duplicate.
	rule, err := s.AddRule("files", "f1", Rule{Executable: "/usr/bin/cat", Decision: "deny"})
	if err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	if rule.ID != "r1" {
		t.Errorf("expected existing rule ID r1, got %s", rule.ID)
	}
	if rule.Decision != "deny" {
		t.Errorf("expected decision updated to deny, got %s", rule.Decision)
	}

	wl := s.Get()
	if len(wl.Files[0].Rules) != 1 {
		t.Fatalf("expected 1 rule (merged), got %d", len(wl.Files[0].Rules))
	}
}

func TestAddRule_MergesDuplicateOnNetwork(t *testing.T) {
	s := newTestStore(t)

	// Add an initial rule to the network entry
	r1, err := s.AddRule("network", "n1", Rule{Executable: "/usr/bin/curl", Decision: "allow"})
	if err != nil {
		t.Fatalf("AddRule: %v", err)
	}

	// Adding the same executable again should merge, not duplicate
	r2, err := s.AddRule("network", "n1", Rule{Executable: "/usr/bin/curl", Decision: "deny"})
	if err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	if r2.ID != r1.ID {
		t.Errorf("expected same rule ID %s, got %s", r1.ID, r2.ID)
	}
	if r2.Decision != "deny" {
		t.Errorf("expected decision deny, got %s", r2.Decision)
	}

	wl := s.Get()
	for _, e := range wl.Network {
		if e.ID == "n1" {
			if len(e.Rules) != 1 {
				t.Fatalf("expected 1 rule (merged), got %d", len(e.Rules))
			}
		}
	}
}

func TestAddRule_MergesDuplicateOnExecutableEntry(t *testing.T) {
	s := newTestStore(t)

	// Add an executable entry
	entry, err := s.AddEntry("executables", WatchlistEntry{Path: "/usr/bin/curl"})
	if err != nil {
		t.Fatalf("AddEntry: %v", err)
	}

	// Add a rule for network type, resource evil.com:443
	r1, err := s.AddRule("executables", entry.ID, Rule{
		Resource: "evil.com:443", Type: "network", Decision: "allow",
	})
	if err != nil {
		t.Fatalf("AddRule: %v", err)
	}

	// Adding the same resource+type should merge
	r2, err := s.AddRule("executables", entry.ID, Rule{
		Resource: "evil.com:443", Type: "network", Decision: "deny",
	})
	if err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	if r2.ID != r1.ID {
		t.Errorf("expected same rule ID %s, got %s", r1.ID, r2.ID)
	}
	if r2.Decision != "deny" {
		t.Errorf("expected decision deny, got %s", r2.Decision)
	}

	// Different resource should NOT merge
	_, err = s.AddRule("executables", entry.ID, Rule{
		Resource: "good.com:443", Type: "network", Decision: "allow",
	})
	if err != nil {
		t.Fatalf("AddRule: %v", err)
	}

	wl := s.Get()
	for _, e := range wl.Executables {
		if e.ID == entry.ID {
			if len(e.Rules) != 2 {
				t.Fatalf("expected 2 rules (merged + new), got %d", len(e.Rules))
			}
		}
	}
}

func TestUpdateRule(t *testing.T) {
	s := newTestStore(t)

	// Update existing rule r1 from allow to deny
	err := s.UpdateRule("r1", Rule{Executable: "/usr/bin/cat", Decision: "deny"})
	if err != nil {
		t.Fatalf("UpdateRule: %v", err)
	}

	wl := s.Get()
	found := false
	for _, e := range wl.Files {
		for _, r := range e.Rules {
			if r.ID == "r1" {
				found = true
				if r.Decision != "deny" {
					t.Errorf("expected decision deny, got %s", r.Decision)
				}
			}
		}
	}
	if !found {
		t.Error("rule r1 not found after update")
	}

	// Update non-existent
	err = s.UpdateRule("nonexistent", Rule{Decision: "allow"})
	if err == nil {
		t.Fatal("expected error updating non-existent rule")
	}
}

func TestRemoveRule(t *testing.T) {
	s := newTestStore(t)

	err := s.RemoveRule("r1")
	if err != nil {
		t.Fatalf("RemoveRule: %v", err)
	}

	wl := s.Get()
	for _, e := range wl.Files {
		for _, r := range e.Rules {
			if r.ID == "r1" {
				t.Error("rule r1 should have been removed")
			}
		}
	}

	// Remove non-existent
	err = s.RemoveRule("nonexistent")
	if err == nil {
		t.Fatal("expected error removing non-existent rule")
	}
}

func TestFindOrCreateEntry_FindsExisting(t *testing.T) {
	s := newTestStore(t)

	entry, created, err := s.FindOrCreateEntry("files", "/tmp/existing", "")
	if err != nil {
		t.Fatalf("FindOrCreateEntry: %v", err)
	}
	if created {
		t.Error("expected created=false for existing entry")
	}
	if entry.ID != "f1" {
		t.Errorf("expected ID f1, got %s", entry.ID)
	}
}

func TestFindOrCreateEntry_CreatesNew(t *testing.T) {
	s := newTestStore(t)

	entry, created, err := s.FindOrCreateEntry("files", "/tmp/brand-new", "")
	if err != nil {
		t.Fatalf("FindOrCreateEntry: %v", err)
	}
	if !created {
		t.Error("expected created=true for new entry")
	}
	if entry.ID == "" {
		t.Error("expected auto-generated ID")
	}
	if entry.Path != "/tmp/brand-new" {
		t.Errorf("expected path /tmp/brand-new, got %s", entry.Path)
	}

	wl := s.Get()
	if len(wl.Files) != 2 {
		t.Errorf("expected 2 file entries, got %d", len(wl.Files))
	}
}

func TestFindOrCreateEntry_NetworkByDestination(t *testing.T) {
	s := newTestStore(t)

	entry, created, err := s.FindOrCreateEntry("network", "", "example.com:443")
	if err != nil {
		t.Fatalf("FindOrCreateEntry: %v", err)
	}
	if created {
		t.Error("expected created=false for existing network entry")
	}
	if entry.ID != "n1" {
		t.Errorf("expected ID n1, got %s", entry.ID)
	}
}

func TestFindOrCreateEntry_InvalidSection(t *testing.T) {
	s := newTestStore(t)

	_, _, err := s.FindOrCreateEntry("bogus", "/tmp/x", "")
	if err == nil {
		t.Fatal("expected error for invalid section")
	}
}

// --- LookupRule Tests ---

const lookupTestYAML = `files:
  - id: f1
    path: "/etc/shadow"
    rules:
      - id: r1
        executable: "/usr/bin/cat"
        decision: deny
      - id: r2
        executable: "/usr/bin/vim"
        decision: allow
network:
  - id: n1
    destination: "evil.com:443"
    rules:
      - id: r3
        executable: "*"
        decision: deny
executables:
  - id: e1
    path: "/usr/bin/curl"
    rules:
      - id: r4
        resource: "evil.com:443"
        type: network
        decision: deny
      - id: r5
        resource: "*"
        type: network
        decision: allow
        order: 99
`

func newLookupTestStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "watchlist.yaml")
	if err := os.WriteFile(path, []byte(lookupTestYAML), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	return s
}

func TestLookupRule_FileRuleExactExeMatch(t *testing.T) {
	s := newLookupTestStore(t)

	rule, found := s.LookupRule("/usr/bin/cat", "file", "/etc/shadow")
	if !found {
		t.Fatal("expected to find a matching rule")
	}
	if rule.Decision != "deny" {
		t.Errorf("expected deny, got %s", rule.Decision)
	}
	if rule.ID != "r1" {
		t.Errorf("expected rule r1, got %s", rule.ID)
	}
}

func TestLookupRule_FileRuleDifferentExe(t *testing.T) {
	s := newLookupTestStore(t)

	rule, found := s.LookupRule("/usr/bin/vim", "file", "/etc/shadow")
	if !found {
		t.Fatal("expected to find a matching rule")
	}
	if rule.Decision != "allow" {
		t.Errorf("expected allow, got %s", rule.Decision)
	}
	if rule.ID != "r2" {
		t.Errorf("expected rule r2, got %s", rule.ID)
	}
}

func TestLookupRule_NoMatch(t *testing.T) {
	s := newLookupTestStore(t)

	_, found := s.LookupRule("/usr/bin/unknown", "file", "/etc/shadow")
	if found {
		t.Fatal("expected no match for unknown executable")
	}
}

func TestLookupRule_NetworkResourceAndExecutableCentric(t *testing.T) {
	s := newLookupTestStore(t)

	// /usr/bin/curl accessing evil.com:443 matches from both resource-centric
	// (n1/r3 wildcard exe, order=0) and executable-centric (e1/r4 order=0,
	// e1/r5 order=99). Order=99 sorts before order=0 (unset), so r5 wins.
	// But r5 is "allow" for resource "*". To test deny specifically, use
	// a non-curl executable that only matches the resource-centric wildcard.
	rule, found := s.LookupRule("/usr/bin/wget", "network", "evil.com:443")
	if !found {
		t.Fatal("expected to find a matching rule")
	}
	if rule.Decision != "deny" {
		t.Errorf("expected deny, got %s", rule.Decision)
	}
	if rule.ID != "r3" {
		t.Errorf("expected rule r3, got %s", rule.ID)
	}

	// For /usr/bin/curl, all three rules match (r3, r4, r5).
	// r5 has explicit order=99, r3 and r4 have order=0 (unset, evaluated first),
	// so r5 is last and wins.
	rule, found = s.LookupRule("/usr/bin/curl", "network", "evil.com:443")
	if !found {
		t.Fatal("expected to find a matching rule for curl")
	}
	if rule.ID != "r5" {
		t.Errorf("expected rule r5 (explicit order wins over unset), got %s", rule.ID)
	}
}

func TestLookupRule_WildcardExecutable(t *testing.T) {
	s := newLookupTestStore(t)

	// Any executable accessing evil.com:443 should match r3 (wildcard *)
	rule, found := s.LookupRule("/usr/bin/anything", "network", "evil.com:443")
	if !found {
		t.Fatal("expected to find a matching rule for wildcard executable")
	}
	if rule.Decision != "deny" {
		t.Errorf("expected deny, got %s", rule.Decision)
	}
	if rule.ID != "r3" {
		t.Errorf("expected rule r3, got %s", rule.ID)
	}
}

func TestLookupRule_DisabledRuleNotMatched(t *testing.T) {
	s := newLookupTestStore(t)

	// Disable rule r1
	disabled := false
	err := s.UpdateRule("r1", Rule{Executable: "/usr/bin/cat", Decision: "deny", Enabled: &disabled})
	if err != nil {
		t.Fatalf("UpdateRule: %v", err)
	}

	_, found := s.LookupRule("/usr/bin/cat", "file", "/etc/shadow")
	if found {
		t.Fatal("expected disabled rule to not match")
	}
}

func TestLookupRule_ExpiredRuleNotMatched(t *testing.T) {
	s := newLookupTestStore(t)

	// Set rule r1 to expired
	past := time.Now().Add(-1 * time.Hour)
	err := s.UpdateRule("r1", Rule{Executable: "/usr/bin/cat", Decision: "deny", Expires: &past})
	if err != nil {
		t.Fatalf("UpdateRule: %v", err)
	}

	_, found := s.LookupRule("/usr/bin/cat", "file", "/etc/shadow")
	if found {
		t.Fatal("expected expired rule to not match")
	}
}

func TestLookupRule_OrderSorting(t *testing.T) {
	s := newLookupTestStore(t)

	// /usr/bin/curl accessing some random network destination
	// should match r5 (resource "*", order 99) from executable-centric
	rule, found := s.LookupRule("/usr/bin/curl", "network", "random.com:80")
	if !found {
		t.Fatal("expected to find a matching rule")
	}
	if rule.ID != "r5" {
		t.Errorf("expected rule r5, got %s", rule.ID)
	}
	if rule.Decision != "allow" {
		t.Errorf("expected allow, got %s", rule.Decision)
	}
}

func TestLookupRule_LaterRuleOverridesEarlier(t *testing.T) {
	s := newTestStore(t)

	// Entry f1 starts with r1: /usr/bin/cat -> allow.
	// Add a wildcard deny rule first? Wait: append wildcard deny after r1,
	// so wildcard deny is later and should override r1.
	rWildDeny, err := s.AddRule("files", "f1", Rule{Executable: "*", Decision: "deny"})
	if err != nil {
		t.Fatalf("AddRule(wildcard deny): %v", err)
	}

	rule, found := s.LookupRule("/usr/bin/cat", "file", "/tmp/existing")
	if !found {
		t.Fatal("expected rule match")
	}
	if rule.ID != rWildDeny.ID || rule.Decision != "deny" {
		t.Fatalf("expected later rule %s (deny) to override earlier rule, got %+v", rWildDeny.ID, rule)
	}

	// Reorder so rWildDeny is first (Order: 1) and r1 is second (Order: 2).
	if err := s.ReorderRules("files", "f1", []string{rWildDeny.ID, "r1"}); err != nil {
		t.Fatalf("ReorderRules(): %v", err)
	}

	rule, found = s.LookupRule("/usr/bin/cat", "file", "/tmp/existing")
	if !found {
		t.Fatal("expected rule match after reorder")
	}
	if rule.ID != "r1" || rule.Decision != "allow" {
		t.Fatalf("expected reordered later rule r1 (allow) to win, got %+v", rule)
	}

	// Appending a new matching rule with Order==0 should get Order = maxOrder + 1
	// so it naturally overrides earlier ordered rules.
	rGlobDeny, err := s.AddRule("files", "f1", Rule{Executable: "/usr/bin/*", Decision: "deny"})
	if err != nil {
		t.Fatalf("AddRule(glob deny): %v", err)
	}
	if rGlobDeny.Order != 3 {
		t.Fatalf("expected appended rule Order=3 (maxOrder+1), got %d", rGlobDeny.Order)
	}

	rule, found = s.LookupRule("/usr/bin/cat", "file", "/tmp/existing")
	if !found {
		t.Fatal("expected rule match after append")
	}
	if rule.ID != rGlobDeny.ID || rule.Decision != "deny" {
		t.Fatalf("expected newly appended rule %s (deny) to override earlier ordered rules, got %+v", rGlobDeny.ID, rule)
	}
}

func TestNoTaintAndShouldSkipTaint(t *testing.T) {
	s := newTestStore(t)

	// Add allow rule with NoTaint on a new executable pattern.
	r, err := s.AddRule("files", "f1", Rule{
		Executable: "/bin/bash",
		Decision:   "allow",
		NoTaint:    true,
	})
	if err != nil {
		t.Fatalf("AddRule(): %v", err)
	}
	if !r.NoTaint {
		t.Fatal("expected NoTaint=true on added rule")
	}
	if !s.ShouldSkipTaint("/bin/bash", "/tmp/existing") {
		t.Fatal("expected ShouldSkipTaint=true for allow+NoTaint rule")
	}
	if s.ShouldSkipTaint("/usr/bin/cat", "/tmp/existing") {
		t.Fatal("expected ShouldSkipTaint=false when NoTaint is false")
	}

	// Merging overlapping rule updates NoTaint.
	merged, err := s.AddRule("files", "f1", Rule{
		Executable: "/bin/bash",
		Decision:   "allow",
		NoTaint:    false,
	})
	if err != nil {
		t.Fatalf("AddRule(merge): %v", err)
	}
	if merged.NoTaint {
		t.Fatal("expected merged rule to update NoTaint=false")
	}
	if s.ShouldSkipTaint("/bin/bash", "/tmp/existing") {
		t.Fatal("expected ShouldSkipTaint=false after merge cleared NoTaint")
	}

	// Deny rule with NoTaint should NOT skip taint.
	if err := s.UpdateRule(r.ID, Rule{
		Executable: "/bin/bash",
		Decision:   "deny",
		NoTaint:    true,
	}); err != nil {
		t.Fatalf("UpdateRule(): %v", err)
	}
	if s.ShouldSkipTaint("/bin/bash", "/tmp/existing") {
		t.Fatal("expected ShouldSkipTaint=false for deny rule")
	}
}

func TestHasChangedOnDisk(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "watchlist.yaml")

	s, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore(): %v", err)
	}

	changed, err := s.HasChangedOnDisk()
	if err != nil {
		t.Fatalf("HasChangedOnDisk(): %v", err)
	}
	if changed {
		t.Fatal("expected HasChangedOnDisk=false immediately after NewStore")
	}

	if _, err := s.AddEntry("files", WatchlistEntry{Path: "/tmp/extra"}); err != nil {
		t.Fatalf("AddEntry(): %v", err)
	}
	changed, err = s.HasChangedOnDisk()
	if err != nil {
		t.Fatalf("HasChangedOnDisk() after AddEntry: %v", err)
	}
	if changed {
		t.Fatal("expected HasChangedOnDisk=false after Store's own write")
	}

	// External edit on disk should be detected.
	if err := os.WriteFile(path, []byte("files:\n  - path: /tmp/external\n"), 0600); err != nil {
		t.Fatalf("WriteFile(): %v", err)
	}
	changed, err = s.HasChangedOnDisk()
	if err != nil {
		t.Fatalf("HasChangedOnDisk() after external write: %v", err)
	}
	if !changed {
		t.Fatal("expected HasChangedOnDisk=true after external write")
	}

	if err := s.Reload(); err != nil {
		t.Fatalf("Reload(): %v", err)
	}
	changed, err = s.HasChangedOnDisk()
	if err != nil {
		t.Fatalf("HasChangedOnDisk() after Reload: %v", err)
	}
	if changed {
		t.Fatal("expected HasChangedOnDisk=false after Reload")
	}
}

func TestAddRuleOverlapUpdatesEnabledAndOrder(t *testing.T) {
	s := newTestStore(t)

	disabled := false
	if err := s.UpdateRule("r1", Rule{
		Executable: "/usr/bin/cat",
		Decision:   "allow",
		Order:      1,
		Enabled:    &disabled,
	}); err != nil {
		t.Fatalf("UpdateRule(r1): %v", err)
	}
	if _, err := s.AddRule("files", "f1", Rule{
		Executable: "*",
		Decision:   "allow",
		Order:      5,
	}); err != nil {
		t.Fatalf("AddRule(*): %v", err)
	}

	// Re-adding overlapping rule for /usr/bin/cat with default Enabled (nil) and Order 0
	// must re-enable it and bump its Order to maxOrder+1 (6) so it wins over Order 5.
	merged, err := s.AddRule("files", "f1", Rule{
		Executable: "/usr/bin/cat",
		Decision:   "deny",
	})
	if err != nil {
		t.Fatalf("AddRule(overlap): %v", err)
	}
	if !merged.IsEnabled() {
		t.Fatal("expected overlapping AddRule to re-enable disabled rule")
	}
	if merged.Order != 6 {
		t.Fatalf("expected overlapping AddRule Order=6 (maxOrder+1), got %d", merged.Order)
	}

	winning, found := s.LookupRule("/usr/bin/cat", "file", "/tmp/existing")
	if !found || winning.Decision != "deny" || winning.ID != "r1" {
		t.Fatalf("expected re-enabled bumped rule r1 (deny) to win, got (%+v, %v)", winning, found)
	}
}

func TestUpdateRulePreservesOrderWhenZero(t *testing.T) {
	s := newTestStore(t)

	if err := s.UpdateRule("r1", Rule{
		Executable: "/usr/bin/cat",
		Decision:   "allow",
		Order:      4,
	}); err != nil {
		t.Fatalf("UpdateRule(set order): %v", err)
	}

	if err := s.UpdateRule("r1", Rule{
		Executable: "/usr/bin/cat",
		Decision:   "deny",
	}); err != nil {
		t.Fatalf("UpdateRule(omit order): %v", err)
	}

	wl := s.Get()
	if wl.Files[0].Rules[0].Order != 4 {
		t.Fatalf("expected Order=4 to be preserved, got %d", wl.Files[0].Rules[0].Order)
	}
}

func TestReorderRulesResetsOmittedRulesOrderToZero(t *testing.T) {
	s := newTestStore(t)
	r2, err := s.AddRule("files", "f1", Rule{Executable: "/usr/bin/vim", Decision: "deny"})
	if err != nil {
		t.Fatalf("AddRule(r2): %v", err)
	}
	r3, err := s.AddRule("files", "f1", Rule{Executable: "/usr/bin/sed", Decision: "allow"})
	if err != nil {
		t.Fatalf("AddRule(r3): %v", err)
	}
	if err := s.ReorderRules("files", "f1", []string{"r1", r2.ID, r3.ID}); err != nil {
		t.Fatalf("ReorderRules(all): %v", err)
	}

	// Omit r2 from ReorderRules -> r2.Order must reset to 0.
	if err := s.ReorderRules("files", "f1", []string{r3.ID, "r1"}); err != nil {
		t.Fatalf("ReorderRules(partial): %v", err)
	}

	orders := map[string]int{}
	for _, r := range s.Get().Files[0].Rules {
		orders[r.ID] = r.Order
	}
	if orders[r3.ID] != 1 || orders["r1"] != 2 || orders[r2.ID] != 0 {
		t.Fatalf("unexpected orders after partial reorder: %+v", orders)
	}
}

func TestLookupRuleBroadEntryOrderDoesNotOverrideSpecificEntry(t *testing.T) {
	for _, broadFirst := range []bool{true, false} {
		name := "broad_first"
		if !broadFirst {
			name = "specific_first"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			s, err := NewStore(filepath.Join(dir, "watchlist.yaml"))
			if err != nil {
				t.Fatalf("NewStore: %v", err)
			}

			broad := WatchlistEntry{
				ID:   "broad",
				Path: "/home/alice/**",
				Rules: []Rule{
					{ID: "r-broad", Executable: "*", Decision: "allow", Order: 10},
				},
			}
			specific := WatchlistEntry{
				ID:   "specific",
				Path: "/home/alice/.ssh/id_rsa",
				Rules: []Rule{
					{ID: "r-specific", Executable: "/usr/bin/curl", Decision: "deny", Order: 0},
				},
			}
			files := []WatchlistEntry{broad, specific}
			if !broadFirst {
				files = []WatchlistEntry{specific, broad}
			}
			if err := s.Save(Watchlist{Files: files}); err != nil {
				t.Fatalf("Save: %v", err)
			}

			rule, found := s.LookupRule("/usr/bin/curl", "file", "/home/alice/.ssh/id_rsa")
			if !found {
				t.Fatal("expected matching rule")
			}
			if rule.ID != "r-specific" || rule.Decision != "deny" {
				t.Fatalf("expected specific entry rule to win over broad ordered entry, got %+v", rule)
			}
		})
	}
}

func TestStoreRollsBackInMemoryStateOnWriteFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "watchlist.yaml")
	s, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := s.Save(Watchlist{
		Files: []WatchlistEntry{
			{
				ID:   "f1",
				Path: "/tmp/keep",
				Rules: []Rule{
					{ID: "r1", Executable: "/usr/bin/cat", Decision: "allow"},
				},
			},
		},
	}); err != nil {
		t.Fatalf("Save(initial): %v", err)
	}

	// Replace the target file with a directory so atomic rename fails.
	if err := os.Remove(path); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}

	if err := s.Save(Watchlist{}); err == nil {
		t.Fatal("expected Save error")
	}
	if err := s.SaveText("files:\n  - path: /tmp/other\n"); err == nil {
		t.Fatal("expected SaveText error")
	}
	if _, err := s.AddEntry("files", WatchlistEntry{Path: "/tmp/new"}); err == nil {
		t.Fatal("expected AddEntry error")
	}
	if err := s.RemoveEntry("files", "f1"); err == nil {
		t.Fatal("expected RemoveEntry error")
	}
	if _, err := s.AddRule("files", "f1", Rule{Executable: "/usr/bin/vim", Decision: "deny"}); err == nil {
		t.Fatal("expected AddRule error")
	}
	if err := s.UpdateRule("r1", Rule{Executable: "/usr/bin/cat", Decision: "deny"}); err == nil {
		t.Fatal("expected UpdateRule error")
	}
	if err := s.ReorderRules("files", "f1", []string{"r1"}); err == nil {
		t.Fatal("expected ReorderRules error")
	}
	if err := s.RemoveRule("r1"); err == nil {
		t.Fatal("expected RemoveRule error")
	}
	if _, _, err := s.FindOrCreateEntry("files", "/tmp/created", ""); err == nil {
		t.Fatal("expected FindOrCreateEntry error")
	}

	got := s.Get()
	if len(got.Files) != 1 || got.Files[0].ID != "f1" || len(got.Files[0].Rules) != 1 || got.Files[0].Rules[0].Decision != "allow" {
		t.Fatalf("expected in-memory state rolled back after write failures, got %+v", got)
	}
}

func TestAddEntryAssignsRuleIDsAndDeepCopiesPointers(t *testing.T) {
	s := newTestStore(t)

	enabled := true
	expires := time.Now().Add(time.Hour).UTC()
	added, err := s.AddEntry("files", WatchlistEntry{
		Path: "/tmp/with-rules",
		Rules: []Rule{
			{
				Executable: "/usr/bin/cat",
				Decision:   "allow",
				Enabled:    &enabled,
				Expires:    &expires,
			},
		},
	})
	if err != nil {
		t.Fatalf("AddEntry: %v", err)
	}
	if added.Rules[0].ID == "" {
		t.Fatal("expected AddEntry to assign missing ID on embedded rule")
	}

	// Mutate caller's pointers and returned copy pointers.
	enabled = false
	expires = time.Now().Add(-time.Hour)
	*added.Rules[0].Enabled = false
	*added.Rules[0].Expires = expires

	stored := s.Get()
	var found *Rule
	for i := range stored.Files {
		if stored.Files[i].ID == added.ID {
			found = &stored.Files[i].Rules[0]
		}
	}
	if found == nil || !found.IsEnabled() || found.IsExpired() {
		t.Fatalf("expected stored rule pointers to be isolated from caller mutations, got %+v", found)
	}
}

func TestSaveTextStrictDecodingAndValidation(t *testing.T) {
	s := newTestStore(t)

	if err := s.SaveText("unknown_section:\n  - path: /tmp/x\n"); err == nil {
		t.Fatal("expected SaveText to reject unknown YAML fields")
	}
	if err := s.SaveText("files:\n  - path: /tmp/x\n    rules:\n      - executable: /usr/bin/cat\n        decision: maybe\n"); err == nil {
		t.Fatal("expected SaveText to reject invalid rule decision")
	}
	if err := s.SaveText("executables:\n  - path: /usr/bin/cat\n    rules:\n      - resource: /tmp/x\n        type: invalid\n        decision: allow\n"); err == nil {
		t.Fatal("expected SaveText to reject invalid rule type")
	}
	// Empty string should cleanly clear the watchlist.
	if err := s.SaveText(""); err != nil {
		t.Fatalf("expected empty SaveText to succeed, got: %v", err)
	}
	got := s.Get()
	if len(got.Files) != 0 || len(got.Network) != 0 || len(got.Executables) != 0 {
		t.Fatalf("expected empty watchlist after empty SaveText, got %+v", got)
	}
}

func TestGlobMatchPathEdgeCasesAndSymlinkCanonicalization(t *testing.T) {
	if globMatchPath("", "") {
		t.Fatal("expected globMatchPath(\"\", \"\") to return false")
	}
	if globMatchPath("", "/tmp/a") {
		t.Fatal("expected empty pattern to return false")
	}

	t.Setenv("HOME", "/")
	if got := expandTildePath("~/etc/shadow"); got != "/etc/shadow" {
		t.Fatalf("expandTildePath with HOME=/ returned %q, want /etc/shadow", got)
	}
	if got := expandTildePath("~otheruser/.ssh/id_rsa"); got != "~otheruser/.ssh/id_rsa" {
		t.Fatalf("expandTildePath corrupted ~otheruser path: %q", got)
	}

	if !globMatchPath("/usr/bin//curl", "/usr/bin/./curl") {
		t.Fatal("expected cleaned paths to match")
	}

	// Symlink canonicalization (like /bin/curl -> /usr/bin/curl).
	dir := t.TempDir()
	realBin := filepath.Join(dir, "usr", "bin")
	if err := os.MkdirAll(realBin, 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	realTool := filepath.Join(realBin, "mytool")
	if err := os.WriteFile(realTool, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	linkBin := filepath.Join(dir, "bin")
	if err := os.Symlink(realBin, linkBin); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	linkTool := filepath.Join(linkBin, "mytool")

	if !MatchesExecutable(linkTool, realTool) {
		t.Fatalf("expected symlinked pattern %q to match real exe %q", linkTool, realTool)
	}
	if !MatchesExecutable(realTool, linkTool) {
		t.Fatalf("expected real pattern %q to match symlinked exe %q", realTool, linkTool)
	}
	if !MatchesExecutable(filepath.Join(linkBin, "*"), realTool) {
		t.Fatalf("expected symlinked glob %q to match real exe %q", filepath.Join(linkBin, "*"), realTool)
	}
}

func TestStoreSnapshotAndFindOrCreateEntryAndAddRule(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watchlist.yaml")
	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}

	wl1, text1, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot() error: %v", err)
	}
	if len(wl1.Files) == 0 || text1 == "" {
		t.Fatal("expected non-empty snapshot")
	}

	entry, rule, created, err := store.FindOrCreateEntryAndAddRule("files", "/tmp/new-secret.env", "", Rule{
		Executable: "/usr/bin/cat",
		Decision:   "allow",
	})
	if err != nil {
		t.Fatalf("FindOrCreateEntryAndAddRule() error: %v", err)
	}
	if !created || entry.ID == "" || rule.ID == "" {
		t.Fatalf("unexpected result: entry=%+v rule=%+v created=%v", entry, rule, created)
	}

	// Second call reuses existing entry and updates rule.
	entry2, rule2, created2, err := store.FindOrCreateEntryAndAddRule("files", "/tmp/new-secret.env", "", Rule{
		Executable: "/usr/bin/cat",
		Decision:   "deny",
	})
	if err != nil {
		t.Fatalf("second FindOrCreateEntryAndAddRule() error: %v", err)
	}
	if created2 || entry2.ID != entry.ID || rule2.Decision != "deny" {
		t.Fatalf("expected existing entry update, got entry2=%+v rule2=%+v created2=%v", entry2, rule2, created2)
	}

	gotRule, found := store.LookupRule("/usr/bin/cat", "file", "/tmp/new-secret.env")
	if !found || gotRule.Decision != "deny" {
		t.Fatalf("LookupRule() = (%+v, %v), want deny", gotRule, found)
	}

	_, text2, err := store.Snapshot()
	if err != nil {
		t.Fatalf("second Snapshot() error: %v", err)
	}
	if text2 == text1 {
		t.Fatal("expected cached YAML snapshot to invalidate after mutation")
	}
}
