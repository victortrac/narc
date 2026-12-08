package config

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/victortrac/narc/internal/userctx"
	"gopkg.in/yaml.v3"
)

//go:embed default_config.yaml
var defaultConfigYAML []byte

// Config holds daemon configuration persisted to config.yaml.
type Config struct {
	Port                    int      `yaml:"port" json:"port"`
	LogLevel                string   `yaml:"log_level" json:"log_level"`
	TrustedDNSServers       []string `yaml:"trusted_dns_servers" json:"trusted_dns_servers"`
	EnforcementPaused       bool     `yaml:"enforcement_paused" json:"enforcement_paused"`
	WatchlistRefreshSeconds int      `yaml:"watchlist_refresh_seconds" json:"watchlist_refresh_seconds"`
	DNSRefreshSeconds       int      `yaml:"dns_refresh_seconds" json:"dns_refresh_seconds"`
	MaxEvents               int      `yaml:"max_events" json:"max_events"`
	MaxHistoricalProcesses  int      `yaml:"max_historical_processes" json:"max_historical_processes"`
	SkipGlobDirs            []string `yaml:"skip_glob_dirs" json:"skip_glob_dirs"`
}

var (
	defaultConfigOnce  sync.Once
	defaultConfigValue Config
)

// Default returns a Config loaded from the embedded default_config.yaml file.
func Default() Config {
	defaultConfigOnce.Do(func() {
		var cfg Config
		dec := yaml.NewDecoder(bytes.NewReader(defaultConfigYAML))
		dec.KnownFields(true)
		if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
			panic(fmt.Sprintf("parse embedded default_config.yaml: %v", err))
		}
		defaultConfigValue = cfg
	})
	cfg := defaultConfigValue
	cfg.TrustedDNSServers = slices.Clone(defaultConfigValue.TrustedDNSServers)
	cfg.SkipGlobDirs = slices.Clone(defaultConfigValue.SkipGlobDirs)
	return cfg
}

// ConfigPath returns the daemon config YAML file path.
func ConfigPath(configDir string) string {
	return filepath.Join(configDir, "config.yaml")
}

// Load reads configDir/config.yaml, creating it with the embedded defaults if
// missing.
func Load(configDir string) (Config, error) {
	configPath := ConfigPath(configDir)

	data, err := os.ReadFile(configPath)
	if errors.Is(err, os.ErrNotExist) {
		if err := userctx.WriteFileOwned(configPath, defaultConfigYAML, 0600); err != nil {
			return Config{}, err
		}
		return Default(), nil
	}
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return Config{}, err
	}
	def := Default()
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = def.Port
	}
	if strings.TrimSpace(cfg.LogLevel) == "" {
		cfg.LogLevel = def.LogLevel
	}
	if len(cfg.TrustedDNSServers) == 0 {
		cfg.TrustedDNSServers = def.TrustedDNSServers
	}
	if cfg.WatchlistRefreshSeconds <= 0 {
		cfg.WatchlistRefreshSeconds = def.WatchlistRefreshSeconds
	}
	if cfg.DNSRefreshSeconds <= 0 {
		cfg.DNSRefreshSeconds = def.DNSRefreshSeconds
	}
	if cfg.MaxEvents <= 0 {
		cfg.MaxEvents = def.MaxEvents
	}
	if cfg.MaxHistoricalProcesses <= 0 {
		cfg.MaxHistoricalProcesses = def.MaxHistoricalProcesses
	}
	if cfg.SkipGlobDirs == nil {
		cfg.SkipGlobDirs = def.SkipGlobDirs
	}
	return cfg, nil
}

// Save writes configDir/config.yaml.
func Save(configDir string, cfg Config) error {
	return writeYAML(ConfigPath(configDir), cfg)
}

// WatchlistPath returns the watchlist YAML file path.
func WatchlistPath(configDir string) string {
	return filepath.Join(configDir, "watchlist.yaml")
}

// TaintStatePath returns the runtime taint-state persistence path.
func TaintStatePath(configDir string) string {
	return filepath.Join(configDir, "taint-state.json")
}

func writeYAML(path string, v any) error {
	data, err := yaml.Marshal(v)
	if err != nil {
		return err
	}
	return userctx.WriteFileOwned(path, data, 0600)
}
