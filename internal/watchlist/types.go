package watchlist

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// Watchlist is the top-level structure persisted to watchlist.yaml.
type Watchlist struct {
	Files       []WatchlistEntry `yaml:"files,omitempty" json:"files,omitempty"`
	Network     []WatchlistEntry `yaml:"network,omitempty" json:"network,omitempty"`
	Executables []WatchlistEntry `yaml:"executables,omitempty" json:"executables,omitempty"`
}

// WatchlistEntry is a single watched file, network destination, or executable.
type WatchlistEntry struct {
	ID          string `yaml:"id,omitempty" json:"id,omitempty"`
	Path        string `yaml:"path,omitempty" json:"path,omitempty"`               // files & executables
	Destination string `yaml:"destination,omitempty" json:"destination,omitempty"` // network
	Rules       []Rule `yaml:"rules,omitempty" json:"rules,omitempty"`
}

// Key returns the identifying value of this entry (path or destination).
func (e WatchlistEntry) Key() string {
	if e.Destination != "" {
		return e.Destination
	}
	return e.Path
}

// Rule defines an allow/deny decision attached to a watchlist entry.
type Rule struct {
	ID         string     `yaml:"id,omitempty" json:"id,omitempty"`
	Executable string     `yaml:"executable,omitempty" json:"executable,omitempty"` // file/network entry rules
	Resource   string     `yaml:"resource,omitempty" json:"resource,omitempty"`     // executable entry rules
	Type       string     `yaml:"type,omitempty" json:"type,omitempty"`             // "file" or "network"
	Decision   string     `yaml:"decision" json:"decision"`                        // "allow" or "deny"
	Order      int        `yaml:"order,omitempty" json:"order,omitempty"`
	Enabled    *bool      `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Expires    *time.Time `yaml:"expires,omitempty" json:"expires,omitempty"`
}

// IsEnabled returns true if the rule is enabled (nil means true).
func (r Rule) IsEnabled() bool {
	return r.Enabled == nil || *r.Enabled
}

// IsExpired returns true if the rule has an expiry time in the past.
func (r Rule) IsExpired() bool {
	return r.Expires != nil && r.Expires.Before(time.Now())
}

// FilePaths returns all file path patterns from the watchlist.
func (wl Watchlist) FilePaths() []string {
	paths := make([]string, 0, len(wl.Files))
	for _, f := range wl.Files {
		if f.Path != "" {
			paths = append(paths, f.Path)
		}
	}
	return paths
}

// NetworkDestinations returns all network destination patterns from the watchlist.
func (wl Watchlist) NetworkDestinations() []string {
	dests := make([]string, 0, len(wl.Network))
	for _, n := range wl.Network {
		if n.Destination != "" {
			dests = append(dests, n.Destination)
		}
	}
	return dests
}

// GenerateID creates a short random hex ID.
func GenerateID() string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("failed to generate random ID: %v", err))
	}
	return hex.EncodeToString(b)
}

// MatchesExecutable reports whether exe matches the given pattern using glob semantics.
func MatchesExecutable(pattern, exe string) bool {
	return globMatchPath(pattern, exe)
}

// MatchesPath reports whether the value matches the given path pattern using glob semantics.
func MatchesPath(pattern, value string) bool {
	return globMatchPath(pattern, value)
}

// FormatNetworkResource normalizes a host:port or IP:port resource, bracketing IPv6.
func FormatNetworkResource(host string, port uint16) string {
	host = strings.TrimSpace(host)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			host = ip4.String()
		} else {
			host = ip.String()
		}
	} else {
		host = strings.TrimSuffix(strings.ToLower(host), ".")
	}
	return net.JoinHostPort(host, strconv.FormatUint(uint64(port), 10))
}

// ParseNetworkResource parses a network resource of the form host:port.
func ParseNetworkResource(value string) (string, uint16, bool) {
	host, portValue, err := net.SplitHostPort(value)
	if err != nil {
		return "", 0, false
	}

	port, err := strconv.ParseUint(portValue, 10, 16)
	if err != nil {
		return "", 0, false
	}
	if strings.TrimSpace(host) == "" {
		return "", 0, false
	}
	return host, uint16(port), true
}

// NormalizeNetworkResource parses and re-formats a network resource.
func NormalizeNetworkResource(value string) (string, bool) {
	host, port, ok := ParseNetworkResource(strings.TrimSpace(value))
	if !ok {
		return "", false
	}
	return FormatNetworkResource(host, port), true
}
