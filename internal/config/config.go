package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/victortrac/narc/internal/userctx"
)

// Config holds daemon configuration.
type Config struct {
	Port              int      `json:"port"`
	LogLevel          string   `json:"log_level"`
	TrustedDNSServers []string `json:"trusted_dns_servers"`
	EnforcementPaused bool     `json:"enforcement_paused"`
}

// Default returns a Config with sensible defaults.
func Default() Config {
	return Config{
		Port:              8844,
		LogLevel:          "info",
		TrustedDNSServers: []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"},
	}
}

// Load reads configDir/config.json, creating it with defaults if missing.
// It returns the loaded Config.
func Load(configDir string) (Config, error) {
	configPath := filepath.Join(configDir, "config.json")

	// If config.json does not exist, create it with defaults and return defaults.
	if _, err := os.Stat(configPath); errors.Is(err, os.ErrNotExist) {
		def := Default()
		if err := writeJSON(configPath, def); err != nil {
			return Config{}, err
		}
		return def, nil
	}

	// Config file exists — read and parse it.
	data, err := os.ReadFile(configPath)
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, err
	}
	if len(cfg.TrustedDNSServers) == 0 {
		cfg.TrustedDNSServers = Default().TrustedDNSServers
	}
	return cfg, nil
}

// Save writes configDir/config.json.
func Save(configDir string, cfg Config) error {
	return writeJSON(filepath.Join(configDir, "config.json"), cfg)
}

// WatchlistPath returns the watchlist YAML file path.
func WatchlistPath(configDir string) string {
	return filepath.Join(configDir, "watchlist.yaml")
}

// TaintStatePath returns the runtime taint-state persistence path.
func TaintStatePath(configDir string) string {
	return filepath.Join(configDir, "taint-state.json")
}

// writeJSON marshals v to indented JSON and writes it to path.
func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return userctx.WriteFileOwned(path, data, 0644)
}
