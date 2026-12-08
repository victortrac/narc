package watchlist

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/bmatcuk/doublestar/v4"
)

var fallbackIDCounter atomic.Uint64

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
	NoTaint    bool       `yaml:"no_taint,omitempty" json:"no_taint,omitempty"`
	Order      int        `yaml:"order,omitempty" json:"order,omitempty"`
	Enabled    *bool      `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Expires    *time.Time `yaml:"expires,omitempty" json:"expires,omitempty"`
}

// OrderedRules returns enabled, non-expired rules in evaluation order
// (earliest to latest, so later rules override earlier ones).
func OrderedRules(rules []Rule) []Rule {
	out := make([]Rule, 0, len(rules))
	for _, r := range rules {
		if !r.IsEnabled() || r.IsExpired() {
			continue
		}
		out = append(out, r)
	}
	sortRulesForEvaluation(out)
	return out
}

func effectiveRuleOrder(order int) int {
	if order <= 0 {
		return 0
	}
	return order
}

func sortRulesForEvaluation(rules []Rule) {
	sort.SliceStable(rules, func(i, j int) bool {
		oi, oj := effectiveRuleOrder(rules[i].Order), effectiveRuleOrder(rules[j].Order)
		if oi == 0 && oj == 0 {
			return false
		}
		if oi == 0 {
			return true
		}
		if oj == 0 {
			return false
		}
		return oi < oj
	})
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
		n := uint32(time.Now().UnixNano()) ^ uint32(fallbackIDCounter.Add(1))
		b[0] = byte(n >> 24)
		b[1] = byte(n >> 16)
		b[2] = byte(n >> 8)
		b[3] = byte(n)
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

// MatchesNetworkResource reports whether the resource pattern matches the value.
// A pattern without a port (or with explicit :*) matches any port for the given host/IP.
func MatchesNetworkResource(pattern, value string) bool {
	patternHost, patternPort, okPattern := ParseNetworkResource(pattern)
	valueHost, valuePort, okValue := ParseNetworkResource(value)
	if !okPattern || !okValue {
		return false
	}
	if patternPort != 0 && patternPort != valuePort {
		return false
	}
	if patternHost == valueHost || patternHost == "*" || patternHost == "**" {
		return true
	}
	// If patternHost is a concrete IP address, only an exact IP match applies.
	if net.ParseIP(patternHost) != nil {
		return false
	}
	matched, err := doublestar.Match(patternHost, valueHost)
	if err != nil {
		return false
	}
	return matched
}

// FormatNetworkResource normalizes a network resource. When port is 0, the
// returned value is host-only and matches any port.
func FormatNetworkResource(host string, port uint16) string {
	host = normalizeNetworkHost(host)
	if port == 0 {
		return host
	}
	return net.JoinHostPort(host, strconv.FormatUint(uint64(port), 10))
}

// ParseNetworkResource parses a network resource of the form host, host:*, or host:port.
// A resource without a port (or with :*) matches any port and is returned with port 0.
// Explicit :0 is rejected as invalid.
func ParseNetworkResource(value string) (string, uint16, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", 0, false
	}

	if host, portValue, err := net.SplitHostPort(value); err == nil {
		host = normalizeNetworkHost(host)
		if host == "" {
			return "", 0, false
		}
		if portValue == "*" {
			return host, 0, true
		}
		port, err := strconv.ParseUint(portValue, 10, 16)
		if err != nil || port == 0 {
			return "", 0, false
		}
		return host, uint16(port), true
	}

	host := normalizeNetworkHost(value)
	if host == "" {
		return "", 0, false
	}
	return host, 0, true
}

// NormalizeNetworkResource parses and re-formats a network resource.
func NormalizeNetworkResource(value string) (string, bool) {
	host, port, ok := ParseNetworkResource(strings.TrimSpace(value))
	if !ok {
		return "", false
	}
	return FormatNetworkResource(host, port), true
}

func normalizeNetworkHost(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String()
		}
		return ip.String()
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}
