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
