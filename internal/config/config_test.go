package config

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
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

	if cfg.Port != 8844 {
		t.Errorf("expected port 8844, got %d", cfg.Port)
	}
	if cfg.LogLevel != "info" {
		t.Errorf("expected log level 'info', got %s", cfg.LogLevel)
	}

	configPath := filepath.Join(dir, "config.yaml")
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		t.Fatalf("config.yaml was not created")
	}

	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("failed to read config.yaml: %v", err)
	}
	var parsed Config
	if err := yaml.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("config.yaml is not valid YAML: %v", err)
	}
	if parsed.Port != 8844 {
		t.Errorf("config.yaml port: expected 8844, got %d", parsed.Port)
	}
}

func TestLoadExistingConfig(t *testing.T) {
	dir := t.TempDir()

	custom := Config{Port: 9000, LogLevel: "debug"}
	data, err := yaml.Marshal(custom)
	if err != nil {
		t.Fatalf("failed to marshal config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), data, 0644); err != nil {
		t.Fatalf("failed to write config.yaml: %v", err)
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
	data, err := yaml.Marshal(custom)
	if err != nil {
		t.Fatalf("yaml.Marshal() error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), data, 0644); err != nil {
		t.Fatalf("WriteFile(config.yaml) error: %v", err)
	}

	cfg, err := Load(dir)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if !cfg.EnforcementPaused {
		t.Fatal("expected Load() to preserve persisted enforcement pause state")
	}
}

func TestDefaultConfigNewFields(t *testing.T) {
	cfg := Default()
	if cfg.WatchlistRefreshSeconds != 300 {
		t.Errorf("WatchlistRefreshSeconds = %d, want 300", cfg.WatchlistRefreshSeconds)
	}
	if cfg.DNSRefreshSeconds != 60 {
		t.Errorf("DNSRefreshSeconds = %d, want 60", cfg.DNSRefreshSeconds)
	}
	if cfg.MaxEvents != 10000 {
		t.Errorf("MaxEvents = %d, want 10000", cfg.MaxEvents)
	}
	if cfg.MaxHistoricalProcesses != 1000 {
		t.Errorf("MaxHistoricalProcesses = %d, want 1000", cfg.MaxHistoricalProcesses)
	}
	if len(cfg.SkipGlobDirs) != 20 {
		t.Errorf("len(SkipGlobDirs) = %d, want 20", len(cfg.SkipGlobDirs))
	}
}

func TestLoadPopulatesMissingDefaults(t *testing.T) {
	dir := t.TempDir()
	minimalYAML := `port: 9100
log_level: warn
trusted_dns_servers:
  - 1.1.1.1:53
`
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(minimalYAML), 0644); err != nil {
		t.Fatalf("WriteFile() error: %v", err)
	}

	cfg, err := Load(dir)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	def := Default()
	if cfg.Port != 9100 || cfg.LogLevel != "warn" {
		t.Fatalf("unexpected basic fields: port=%d log=%q", cfg.Port, cfg.LogLevel)
	}
	if cfg.WatchlistRefreshSeconds != def.WatchlistRefreshSeconds {
		t.Errorf("WatchlistRefreshSeconds = %d, want %d", cfg.WatchlistRefreshSeconds, def.WatchlistRefreshSeconds)
	}
	if cfg.DNSRefreshSeconds != def.DNSRefreshSeconds {
		t.Errorf("DNSRefreshSeconds = %d, want %d", cfg.DNSRefreshSeconds, def.DNSRefreshSeconds)
	}
	if cfg.MaxEvents != def.MaxEvents {
		t.Errorf("MaxEvents = %d, want %d", cfg.MaxEvents, def.MaxEvents)
	}
	if cfg.MaxHistoricalProcesses != def.MaxHistoricalProcesses {
		t.Errorf("MaxHistoricalProcesses = %d, want %d", cfg.MaxHistoricalProcesses, def.MaxHistoricalProcesses)
	}
	if len(cfg.SkipGlobDirs) != len(def.SkipGlobDirs) {
		t.Errorf("len(SkipGlobDirs) = %d, want %d", len(cfg.SkipGlobDirs), len(def.SkipGlobDirs))
	}
}

func TestLoadPreservesExplicitEmptySlicesAndCustomValues(t *testing.T) {
	dir := t.TempDir()
	customYAML := `port: 8844
log_level: info
trusted_dns_servers:
  - 9.9.9.9:53
watchlist_refresh_seconds: 120
dns_refresh_seconds: 30
max_events: 5000
max_historical_processes: 250
skip_glob_dirs: []
`
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(customYAML), 0644); err != nil {
		t.Fatalf("WriteFile() error: %v", err)
	}

	cfg, err := Load(dir)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if cfg.WatchlistRefreshSeconds != 120 || cfg.DNSRefreshSeconds != 30 || cfg.MaxEvents != 5000 || cfg.MaxHistoricalProcesses != 250 {
		t.Fatalf("unexpected custom values: %+v", cfg)
	}
	if cfg.SkipGlobDirs == nil || len(cfg.SkipGlobDirs) != 0 {
		t.Fatalf("expected explicit empty SkipGlobDirs to be preserved, got %#v", cfg.SkipGlobDirs)
	}
}

func TestLoadAndSavePermissionsAre0600(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")

	cfg, err := Load(dir)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	configPath := filepath.Join(dir, "config.yaml")
	info, err := os.Stat(configPath)
	if err != nil {
		t.Fatalf("Stat(config.yaml) error: %v", err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("Load() config.yaml perm = %04o, want 0600", got)
	}

	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("Stat(dir) error: %v", err)
	}
	if got := dirInfo.Mode().Perm(); got != 0700 {
		t.Fatalf("Load() config dir perm = %04o, want 0700", got)
	}

	cfg.Port = 9123
	if err := Save(dir, cfg); err != nil {
		t.Fatalf("Save() error: %v", err)
	}
	info, err = os.Stat(configPath)
	if err != nil {
		t.Fatalf("Stat(config.yaml) after Save error: %v", err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("Save() config.yaml perm = %04o, want 0600", got)
	}
}

func TestLoadDefaultsInvalidPortAndEmptyLogLevel(t *testing.T) {
	def := Default()
	cases := []struct {
		name string
		raw  string
	}{
		{name: "zero port and empty log level", raw: "port: 0\nlog_level: \"\"\n"},
		{name: "negative port and whitespace log level", raw: "port: -5\nlog_level: \"   \"\n"},
		{name: "out of range port and omitted log level", raw: "port: 70000\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(tc.raw), 0600); err != nil {
				t.Fatalf("WriteFile() error: %v", err)
			}
			cfg, err := Load(dir)
			if err != nil {
				t.Fatalf("Load() error: %v", err)
			}
			if cfg.Port != def.Port {
				t.Fatalf("Port = %d, want default %d", cfg.Port, def.Port)
			}
			if cfg.LogLevel != def.LogLevel {
				t.Fatalf("LogLevel = %q, want default %q", cfg.LogLevel, def.LogLevel)
			}
		})
	}
}
