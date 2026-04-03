package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultConfig(t *testing.T) {
	cfg := Default()
	if cfg.Port != 8844 {
		t.Errorf("expected default port 8844, got %d", cfg.Port)
	}
	if cfg.LogLevel != "info" {
		t.Errorf("expected default log level 'info', got %s", cfg.LogLevel)
	}
	if len(cfg.TrustedDNSServers) == 0 {
		t.Fatal("expected default trusted DNS servers to be configured")
	}
	if cfg.TrustedDNSServers[0] != "1.1.1.1:53" {
		t.Fatalf("expected first trusted DNS server %q, got %q", "1.1.1.1:53", cfg.TrustedDNSServers[0])
	}
}

func TestLoadCreatesDefaultFiles(t *testing.T) {
	dir := t.TempDir()

	cfg, err := Load(dir)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	// Verify returned config has defaults
	if cfg.Port != 8844 {
		t.Errorf("expected port 8844, got %d", cfg.Port)
	}
	if cfg.LogLevel != "info" {
		t.Errorf("expected log level 'info', got %s", cfg.LogLevel)
	}

	// Verify config.json was created
	configPath := filepath.Join(dir, "config.json")
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		t.Errorf("config.json was not created")
	}

	// Verify the JSON content is valid
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("failed to read config.json: %v", err)
	}
	var parsed Config
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("config.json is not valid JSON: %v", err)
	}
	if parsed.Port != 8844 {
		t.Errorf("config.json port: expected 8844, got %d", parsed.Port)
	}
}

func TestLoadExistingConfig(t *testing.T) {
	dir := t.TempDir()

	// Write a custom config
	custom := Config{Port: 9000, LogLevel: "debug"}
	data, err := json.MarshalIndent(custom, "", "  ")
	if err != nil {
		t.Fatalf("failed to marshal config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), data, 0644); err != nil {
		t.Fatalf("failed to write config.json: %v", err)
	}

	cfg, err := Load(dir)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if cfg.Port != 9000 {
		t.Errorf("expected port 9000, got %d", cfg.Port)
	}
	if cfg.LogLevel != "debug" {
		t.Errorf("expected log level 'debug', got %s", cfg.LogLevel)
	}
}

func TestTaintStatePath(t *testing.T) {
	dir := t.TempDir()
	got := TaintStatePath(dir)
	want := filepath.Join(dir, "taint-state.json")
	if got != want {
		t.Fatalf("TaintStatePath() = %q, want %q", got, want)
	}
}

func TestLoadPersistsEnforcementPaused(t *testing.T) {
	dir := t.TempDir()

	custom := Config{
		Port:              9000,
		LogLevel:          "debug",
		TrustedDNSServers: []string{"1.1.1.1:53"},
		EnforcementPaused: true,
	}
	data, err := json.MarshalIndent(custom, "", "  ")
	if err != nil {
		t.Fatalf("MarshalIndent() error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), data, 0644); err != nil {
		t.Fatalf("WriteFile(config.json) error: %v", err)
	}

	cfg, err := Load(dir)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if !cfg.EnforcementPaused {
		t.Fatal("expected Load() to preserve persisted enforcement pause state")
	}
}
