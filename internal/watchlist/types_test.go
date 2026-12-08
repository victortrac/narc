package watchlist

import (
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestWatchlistYAMLRoundTrip(t *testing.T) {
	enabled := true
	expires := time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)

	original := Watchlist{
		Files: []WatchlistEntry{
			{
				ID:   "f1",
				Path: "/etc/passwd",
				Rules: []Rule{
					{
						ID:         "r1",
						Executable: "/usr/bin/vim",
						Decision:   "allow",
						Enabled:    &enabled,
						Expires:    &expires,
					},
				},
			},
		},
		Network: []WatchlistEntry{
			{
				ID:          "n1",
				Destination: "10.0.0.1:443",
				Rules: []Rule{
					{
						ID:       "r2",
						Decision: "deny",
						Order:    1,
					},
				},
			},
		},
		Executables: []WatchlistEntry{
			{
				ID:   "e1",
				Path: "/usr/bin/curl",
				Rules: []Rule{
					{
						ID:       "r3",
						Resource: "*.example.com",
						Type:     "network",
						Decision: "allow",
					},
				},
			},
		},
	}

	data, err := yaml.Marshal(&original)
	if err != nil {
		t.Fatalf("failed to marshal watchlist: %v", err)
	}

	var decoded Watchlist
	if err := yaml.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("failed to unmarshal watchlist: %v", err)
	}

	// Verify files
	if len(decoded.Files) != 1 {
		t.Fatalf("expected 1 file entry, got %d", len(decoded.Files))
	}
	if decoded.Files[0].ID != "f1" || decoded.Files[0].Path != "/etc/passwd" {
		t.Errorf("file entry mismatch: got ID=%q Path=%q", decoded.Files[0].ID, decoded.Files[0].Path)
	}
	if len(decoded.Files[0].Rules) != 1 {
		t.Fatalf("expected 1 rule on file entry, got %d", len(decoded.Files[0].Rules))
	}
	r := decoded.Files[0].Rules[0]
	if r.ID != "r1" || r.Executable != "/usr/bin/vim" || r.Decision != "allow" {
		t.Errorf("file rule mismatch: %+v", r)
	}
	if r.Enabled == nil || !*r.Enabled {
		t.Errorf("expected Enabled=true, got %v", r.Enabled)
	}
	if r.Expires == nil || !r.Expires.Equal(expires) {
		t.Errorf("expected Expires=%v, got %v", expires, r.Expires)
	}

	// Verify network
	if len(decoded.Network) != 1 {
		t.Fatalf("expected 1 network entry, got %d", len(decoded.Network))
	}
	if decoded.Network[0].Destination != "10.0.0.1:443" {
		t.Errorf("network destination mismatch: got %q", decoded.Network[0].Destination)
	}
	if decoded.Network[0].Rules[0].Decision != "deny" {
		t.Errorf("network rule decision mismatch: got %q", decoded.Network[0].Rules[0].Decision)
	}

	// Verify executables
	if len(decoded.Executables) != 1 {
		t.Fatalf("expected 1 executable entry, got %d", len(decoded.Executables))
	}
	if decoded.Executables[0].Path != "/usr/bin/curl" {
		t.Errorf("executable path mismatch: got %q", decoded.Executables[0].Path)
	}
}

func TestRuleIsEnabled(t *testing.T) {
	t.Run("nil enabled means enabled", func(t *testing.T) {
		r := Rule{Decision: "allow"}
		if !r.IsEnabled() {
			t.Error("expected IsEnabled()=true when Enabled is nil")
		}
	})

	t.Run("explicitly enabled", func(t *testing.T) {
		enabled := true
		r := Rule{Decision: "allow", Enabled: &enabled}
		if !r.IsEnabled() {
			t.Error("expected IsEnabled()=true when Enabled=true")
		}
	})

	t.Run("explicitly disabled", func(t *testing.T) {
		disabled := false
		r := Rule{Decision: "deny", Enabled: &disabled}
		if r.IsEnabled() {
			t.Error("expected IsEnabled()=false when Enabled=false")
		}
	})
}

func TestRuleIsExpired(t *testing.T) {
	t.Run("nil expires means not expired", func(t *testing.T) {
		r := Rule{Decision: "allow"}
		if r.IsExpired() {
			t.Error("expected IsExpired()=false when Expires is nil")
		}
	})

	t.Run("future expiry means not expired", func(t *testing.T) {
		future := time.Now().Add(24 * time.Hour)
		r := Rule{Decision: "allow", Expires: &future}
		if r.IsExpired() {
			t.Error("expected IsExpired()=false when Expires is in the future")
		}
	})

	t.Run("past expiry means expired", func(t *testing.T) {
		past := time.Now().Add(-24 * time.Hour)
		r := Rule{Decision: "deny", Expires: &past}
		if !r.IsExpired() {
			t.Error("expected IsExpired()=true when Expires is in the past")
		}
	})
}

func TestEnabledOmittedFromYAML(t *testing.T) {
	r := Rule{Decision: "allow"}
	data, err := yaml.Marshal(&r)
	if err != nil {
		t.Fatalf("failed to marshal rule: %v", err)
	}

	output := string(data)
	// With omitempty, nil Enabled should not appear in output
	for _, line := range []string{"enabled"} {
		if containsString(output, line) {
			t.Errorf("expected %q to be omitted from YAML output, got:\n%s", line, output)
		}
	}

	// Decision should always be present (no omitempty)
	if !containsString(output, "decision") {
		t.Errorf("expected 'decision' to be present in YAML output, got:\n%s", output)
	}
}

func TestWatchlistEntryKey(t *testing.T) {
	t.Run("returns destination when set", func(t *testing.T) {
		e := WatchlistEntry{Path: "/some/path", Destination: "10.0.0.1:443"}
		if e.Key() != "10.0.0.1:443" {
			t.Errorf("expected Key()=%q, got %q", "10.0.0.1:443", e.Key())
		}
	})

	t.Run("returns path when destination empty", func(t *testing.T) {
		e := WatchlistEntry{Path: "/etc/passwd"}
		if e.Key() != "/etc/passwd" {
			t.Errorf("expected Key()=%q, got %q", "/etc/passwd", e.Key())
		}
	})
}

func TestFilePaths(t *testing.T) {
	wl := Watchlist{
		Files: []WatchlistEntry{
			{Path: "/etc/passwd"},
			{Path: "/etc/shadow"},
			{Path: ""},
		},
	}
	paths := wl.FilePaths()
	if len(paths) != 2 {
		t.Fatalf("expected 2 paths, got %d", len(paths))
	}
	if paths[0] != "/etc/passwd" || paths[1] != "/etc/shadow" {
		t.Errorf("unexpected paths: %v", paths)
	}
}

func TestNetworkDestinations(t *testing.T) {
	wl := Watchlist{
		Network: []WatchlistEntry{
			{Destination: "10.0.0.1:443"},
			{Destination: ""},
			{Destination: "example.com:80"},
		},
	}
	dests := wl.NetworkDestinations()
	if len(dests) != 2 {
		t.Fatalf("expected 2 destinations, got %d", len(dests))
	}
	if dests[0] != "10.0.0.1:443" || dests[1] != "example.com:80" {
		t.Errorf("unexpected destinations: %v", dests)
	}
}

func TestGenerateID(t *testing.T) {
	id := GenerateID()
	if len(id) != 8 {
		t.Errorf("expected ID length 8, got %d: %q", len(id), id)
	}
	// Ensure uniqueness (probabilistic)
	id2 := GenerateID()
	if id == id2 {
		t.Error("two generated IDs should not be equal")
	}
}

func TestParseNetworkResourceHostOnlyMatchesAnyPort(t *testing.T) {
	host, port, ok := ParseNetworkResource("google.com")
	if !ok {
		t.Fatal("expected host-only network resource to parse")
	}
	if host != "google.com" || port != 0 {
		t.Fatalf("ParseNetworkResource() = (%q, %d), want (%q, %d)", host, port, "google.com", 0)
	}

	normalized, ok := NormalizeNetworkResource("google.com")
	if !ok {
		t.Fatal("expected host-only network resource to normalize")
	}
	if normalized != "google.com" {
		t.Fatalf("NormalizeNetworkResource() = %q, want %q", normalized, "google.com")
	}

	if !MatchesNetworkResource("google.com", "google.com:443") {
		t.Fatal("expected host-only rule to match a specific port")
	}
	if MatchesNetworkResource("google.com:80", "google.com:443") {
		t.Fatal("expected explicit-port rule to reject a different port")
	}
}

func TestOrderedRulesAndNoTaintYAML(t *testing.T) {
	enabled := true
	disabled := false
	past := time.Now().Add(-time.Hour)

	rules := []Rule{
		{ID: "r-order2", Decision: "allow", NoTaint: true, Order: 2, Enabled: &enabled},
		{ID: "r-disabled", Decision: "deny", Order: 10, Enabled: &disabled},
		{ID: "r-expired", Decision: "deny", Order: 10, Expires: &past},
		{ID: "r-unset1", Decision: "deny", Order: 0},
		{ID: "r-order1", Decision: "deny", Order: 1},
		{ID: "r-unset2", Decision: "allow", Order: 0},
	}

	ordered := OrderedRules(rules)
	if len(ordered) != 4 {
		t.Fatalf("expected 4 active rules, got %d", len(ordered))
	}
	wantIDs := []string{"r-unset1", "r-unset2", "r-order1", "r-order2"}
	for i, want := range wantIDs {
		if ordered[i].ID != want {
			t.Errorf("ordered[%d].ID = %q, want %q", i, ordered[i].ID, want)
		}
	}

	data, err := yaml.Marshal(&ordered[3])
	if err != nil {
		t.Fatalf("yaml.Marshal() error: %v", err)
	}
	if !containsString(string(data), "no_taint: true") {
		t.Fatalf("expected no_taint in YAML output, got:\n%s", string(data))
	}
	var decoded Rule
	if err := yaml.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("yaml.Unmarshal() error: %v", err)
	}
	if !decoded.NoTaint {
		t.Fatal("expected NoTaint=true after YAML round-trip")
	}
}

func TestOrderedRulesTreatsNegativeOrderAsUnset(t *testing.T) {
	rules := []Rule{
		{ID: "pos", Decision: "allow", Order: 1},
		{ID: "neg", Decision: "deny", Order: -5},
		{ID: "zero", Decision: "deny", Order: 0},
	}

	ordered := OrderedRules(rules)
	if len(ordered) != 3 {
		t.Fatalf("expected 3 rules, got %d", len(ordered))
	}
	if ordered[2].ID != "pos" {
		t.Fatalf("expected positive order rule last, got order %v", ordered)
	}
}

func TestMatchesNetworkResourceWildcardsIPsAndRejectsPortZero(t *testing.T) {
	tests := []struct {
		pattern string
		value   string
		want    bool
	}{
		{"**", "10.0.0.5:443", true},
		{"**:443", "10.0.0.5:443", true},
		{"**:443", "10.0.0.5:80", false},
		{"10.0.0.*", "10.0.0.5:443", true},
		{"10.0.0.*", "10.0.1.5:443", false},
		{"10.0.0.*:443", "10.0.0.5:443", true},
		{"10.0.0.*:443", "10.0.0.5:80", false},
		{"API.Example.COM.:*", "api.example.com:443", true},
		{"*:*", "10.0.0.5:443", true},
		{"[2001:0db8::1]:*", "[2001:db8::1]:443", true},
		{"[2001:0db8::1]:443", "[2001:db8::1]:443", true},
		{"[2001:0db8::1]:80", "[2001:db8::1]:443", false},
		{"google.com:0", "google.com:443", false},
		{"google.com:0", "google.com:0", false},
		{"[2001:db8::1]:0", "[2001:db8::1]:443", false},
		{"", "", false},
	}

	for _, tt := range tests {
		if got := MatchesNetworkResource(tt.pattern, tt.value); got != tt.want {
			t.Errorf("MatchesNetworkResource(%q, %q) = %v, want %v", tt.pattern, tt.value, got, tt.want)
		}
	}

	if _, _, ok := ParseNetworkResource("google.com:0"); ok {
		t.Fatal("expected ParseNetworkResource to reject explicit :0")
	}
	if host, port, ok := ParseNetworkResource("API.Example.COM.:*"); !ok || host != "api.example.com" || port != 0 {
		t.Fatalf("ParseNetworkResource(host:*) = (%q, %d, %v), want (api.example.com, 0, true)", host, port, ok)
	}
}

func containsString(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(substr) == 0 ||
		func() bool {
			for i := 0; i <= len(s)-len(substr); i++ {
				if s[i:i+len(substr)] == substr {
					return true
				}
			}
			return false
		}())
}
