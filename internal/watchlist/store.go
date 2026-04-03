package watchlist

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/victortrac/narc/internal/userctx"
	"gopkg.in/yaml.v3"
)

// Store provides thread-safe access to a watchlist persisted as a YAML file.
type Store struct {
	mu   sync.RWMutex
	path string
	wl   Watchlist
}

// NewStore loads a watchlist from the given YAML file path. If the file does
// not exist, a default watchlist is created and saved. IDs are auto-generated
// for any entries or rules that lack them, and the file is re-saved if any
// IDs were added.
func NewStore(path string) (*Store, error) {
	s := &Store{path: path}

	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read watchlist: %w", err)
		}
		s.wl = DefaultWatchlist()
		if err := s.ensureIDs(); err != nil {
			return nil, err
		}
		if err := s.writeLocked(); err != nil {
			return nil, err
		}
		return s, nil
	}

	if err := yaml.Unmarshal(data, &s.wl); err != nil {
		return nil, fmt.Errorf("parse watchlist: %w", err)
	}

	if err := s.ensureIDs(); err != nil {
		return nil, err
	}

	return s, nil
}

// Get returns a deep copy of the current watchlist.
func (s *Store) Get() Watchlist {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.copyLocked()
}

// GetText returns the current watchlist serialised as a YAML string.
func (s *Store) GetText() (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	data, err := yaml.Marshal(&s.wl)
	if err != nil {
		return "", fmt.Errorf("marshal watchlist: %w", err)
	}
	return string(data), nil
}

// Save replaces the in-memory watchlist and persists it to disk.
func (s *Store) Save(wl Watchlist) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.wl = wl
	assignMissingIDs(&s.wl)
	return s.writeLocked()
}

// Path returns the filesystem path of the watchlist file.
func (s *Store) Path() string {
	return s.path
}

// SaveText parses a YAML string, replaces the in-memory watchlist, generates
// any missing IDs, and persists to disk.
func (s *Store) SaveText(text string) error {
	var wl Watchlist
	if err := yaml.Unmarshal([]byte(text), &wl); err != nil {
		return fmt.Errorf("parse watchlist text: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.wl = wl
	assignMissingIDs(&s.wl)
	return s.writeLocked()
}

// Reload refreshes the in-memory watchlist from disk.
func (s *Store) Reload() error {
	var wl Watchlist

	data, err := os.ReadFile(s.path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read watchlist: %w", err)
		}
		wl = DefaultWatchlist()
	} else if err := yaml.Unmarshal(data, &wl); err != nil {
		return fmt.Errorf("parse watchlist: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.wl = wl
	if assignMissingIDs(&s.wl) {
		return s.writeLocked()
	}
	return nil
}

// DefaultWatchlist returns a watchlist with commonly sensitive file and
// network entries.
func DefaultWatchlist() Watchlist {
	return Watchlist{
		Files: []WatchlistEntry{
			{Path: "~/.aws/credentials"},
			{Path: "~/.aws/config"},
			{Path: "~/.azure/**"},
			{Path: "~/.config/gcloud/application_default_credentials.json"},
			{Path: "~/.docker/config.json"},
			{Path: "~/.kube/config"},
			{Path: "~/.bash_history"},
			{Path: "~/.config/gh/hosts.yml"},
			{Path: "~/.git-credentials"},
			{Path: "~/.netrc"},
			{Path: "~/.zsh_history"},
			{Path: "~/.ssh/*"},
			{Path: "/etc/shadow"},
			{Path: "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"},
			{Path: "/var/run/secrets/kubernetes.io/serviceaccount/token"},
		},
		Network: []WatchlistEntry{
			{Destination: "github.com:443"},
			{Destination: "api.openai.com:443"},
			{Destination: "registry.npmjs.org:443"},
		},
	}
}

// ensureIDs assigns missing IDs and re-saves the file if any were added.
// Caller must not hold mu (or must hold it exclusively).
func (s *Store) ensureIDs() error {
	if assignMissingIDs(&s.wl) {
		return s.writeLocked()
	}
	return nil
}

// assignMissingIDs fills in empty IDs on entries and rules. Returns true if
// any ID was generated.
func assignMissingIDs(wl *Watchlist) bool {
	changed := false
	for i := range wl.Files {
		if wl.Files[i].ID == "" {
			wl.Files[i].ID = GenerateID()
			changed = true
		}
		for j := range wl.Files[i].Rules {
			if wl.Files[i].Rules[j].ID == "" {
				wl.Files[i].Rules[j].ID = GenerateID()
				changed = true
			}
		}
	}
	for i := range wl.Network {
		if wl.Network[i].ID == "" {
			wl.Network[i].ID = GenerateID()
			changed = true
		}
		for j := range wl.Network[i].Rules {
			if wl.Network[i].Rules[j].ID == "" {
				wl.Network[i].Rules[j].ID = GenerateID()
				changed = true
			}
		}
	}
	for i := range wl.Executables {
		if wl.Executables[i].ID == "" {
			wl.Executables[i].ID = GenerateID()
			changed = true
		}
		for j := range wl.Executables[i].Rules {
			if wl.Executables[i].Rules[j].ID == "" {
				wl.Executables[i].Rules[j].ID = GenerateID()
				changed = true
			}
		}
	}
	return changed
}

// writeLocked writes the current watchlist to disk. Caller must ensure
// exclusive access (or call during init before sharing).
func (s *Store) writeLocked() error {
	data, err := yaml.Marshal(&s.wl)
	if err != nil {
		return fmt.Errorf("marshal watchlist: %w", err)
	}
	if err := os.WriteFile(s.path, data, 0600); err != nil {
		return fmt.Errorf("write watchlist: %w", err)
	}
	return nil
}

// copyLocked returns a deep copy of the watchlist. Caller must hold at least
// a read lock.
func (s *Store) copyLocked() Watchlist {
	wl := Watchlist{
		Files:       make([]WatchlistEntry, len(s.wl.Files)),
		Network:     make([]WatchlistEntry, len(s.wl.Network)),
		Executables: make([]WatchlistEntry, len(s.wl.Executables)),
	}
	for i, e := range s.wl.Files {
		wl.Files[i] = copyEntry(e)
	}
	for i, e := range s.wl.Network {
		wl.Network[i] = copyEntry(e)
	}
	for i, e := range s.wl.Executables {
		wl.Executables[i] = copyEntry(e)
	}
	return wl
}

// sectionEntries returns a pointer to the slice for the given section name.
// Returns nil for invalid sections.
func (s *Store) sectionEntries(section string) *[]WatchlistEntry {
	switch section {
	case "files":
		return &s.wl.Files
	case "network":
		return &s.wl.Network
	case "executables":
		return &s.wl.Executables
	default:
		return nil
	}
}

var errInvalidSection = fmt.Errorf("invalid section: must be files, network, or executables")

// AddEntry adds an entry to the given section, auto-generates an ID, saves,
// and returns the entry with its ID.
func (s *Store) AddEntry(section string, entry WatchlistEntry) (WatchlistEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries := s.sectionEntries(section)
	if entries == nil {
		return WatchlistEntry{}, errInvalidSection
	}

	if entry.ID == "" {
		entry.ID = GenerateID()
	}
	*entries = append(*entries, entry)

	if err := s.writeLocked(); err != nil {
		return WatchlistEntry{}, err
	}
	return entry, nil
}

// RemoveEntry removes an entry by ID from the given section.
func (s *Store) RemoveEntry(section, entryID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries := s.sectionEntries(section)
	if entries == nil {
		return errInvalidSection
	}

	updated, ok := removeEntryFromSlice(*entries, entryID)
	if !ok {
		return fmt.Errorf("entry %s not found in section %s", entryID, section)
	}
	*entries = updated

	return s.writeLocked()
}

// AddRule adds a rule to the entry identified by entryID within the given section.
// If an existing rule on the entry matches the same executable (for resource-centric
// entries) or the same resource+type (for executable-centric entries), the existing
// rule's decision is updated instead of creating a duplicate.
func (s *Store) AddRule(section, entryID string, rule Rule) (Rule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries := s.sectionEntries(section)
	if entries == nil {
		return Rule{}, errInvalidSection
	}

	for i := range *entries {
		if (*entries)[i].ID != entryID {
			continue
		}

		// Check for an existing rule that covers the same scope.
		for j := range (*entries)[i].Rules {
			existing := &(*entries)[i].Rules[j]
			if rulesOverlap(section, existing, &rule) {
				existing.Decision = rule.Decision
				existing.Expires = rule.Expires
				existing.Order = rule.Order
				if err := s.writeLocked(); err != nil {
					return Rule{}, err
				}
				return *existing, nil
			}
		}

		if rule.ID == "" {
			rule.ID = GenerateID()
		}
		(*entries)[i].Rules = append((*entries)[i].Rules, rule)
		if err := s.writeLocked(); err != nil {
			return Rule{}, err
		}
		return rule, nil
	}

	return Rule{}, fmt.Errorf("entry %s not found in section %s", entryID, section)
}

// rulesOverlap reports whether two rules on the same entry cover the same scope.
// For resource-centric entries (files/network), rules overlap when they target the
// same executable. For executable-centric entries, rules overlap when they target
// the same resource type and resource pattern.
func rulesOverlap(section string, a, b *Rule) bool {
	switch section {
	case "files", "network":
		return a.Executable == b.Executable
	case "executables":
		return a.Type == b.Type && a.Resource == b.Resource
	default:
		return false
	}
}

// UpdateRule finds a rule by its globally unique ID across all sections and updates it.
func (s *Store) UpdateRule(ruleID string, updated Rule) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	updated.ID = ruleID // preserve original ID

	if updateRuleInSlice(&s.wl.Files, ruleID, updated) ||
		updateRuleInSlice(&s.wl.Network, ruleID, updated) ||
		updateRuleInSlice(&s.wl.Executables, ruleID, updated) {
		return s.writeLocked()
	}

	return fmt.Errorf("rule %s not found", ruleID)
}

// ReorderRules sets the Order field on rules within a specific entry based on
// the provided ordered list of rule IDs. Rules are assigned Order values 1..N
// matching their position in ruleIDs. Any rules not in ruleIDs keep Order 0.
func (s *Store) ReorderRules(section, entryID string, ruleIDs []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries := s.sectionEntries(section)
	if entries == nil {
		return errInvalidSection
	}

	for i := range *entries {
		if (*entries)[i].ID != entryID {
			continue
		}

		// Build lookup from ruleID -> desired position (1-based).
		orderMap := make(map[string]int, len(ruleIDs))
		for pos, id := range ruleIDs {
			orderMap[id] = pos + 1
		}

		// Reorder the slice to match ruleIDs order, then assign Order values.
		rules := (*entries)[i].Rules
		reordered := make([]Rule, 0, len(rules))
		remaining := make([]Rule, 0)

		// Index existing rules by ID.
		rulesByID := make(map[string]Rule, len(rules))
		for _, r := range rules {
			rulesByID[r.ID] = r
		}

		// Add in the requested order.
		for pos, id := range ruleIDs {
			if r, ok := rulesByID[id]; ok {
				r.Order = pos + 1
				reordered = append(reordered, r)
				delete(rulesByID, id)
			}
		}
		// Append any rules not in ruleIDs (preserve their relative order).
		for _, r := range rules {
			if _, ok := rulesByID[r.ID]; ok {
				remaining = append(remaining, r)
				delete(rulesByID, r.ID)
			}
		}
		reordered = append(reordered, remaining...)

		(*entries)[i].Rules = reordered
		return s.writeLocked()
	}

	return fmt.Errorf("entry %s not found in section %s", entryID, section)
}

// RemoveRule finds and removes a rule by its globally unique ID across all sections.
func (s *Store) RemoveRule(ruleID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if removeRuleFromSlice(&s.wl.Files, ruleID) ||
		removeRuleFromSlice(&s.wl.Network, ruleID) ||
		removeRuleFromSlice(&s.wl.Executables, ruleID) {
		return s.writeLocked()
	}

	return fmt.Errorf("rule %s not found", ruleID)
}

// FindOrCreateEntry finds an existing entry by path/destination match, or creates
// a new one. Returns (entry, wasCreated, error).
func (s *Store) FindOrCreateEntry(section, path, destination string) (WatchlistEntry, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries := s.sectionEntries(section)
	if entries == nil {
		return WatchlistEntry{}, false, errInvalidSection
	}

	// Search for existing match
	for _, e := range *entries {
		if path != "" && e.Path == path {
			return e, false, nil
		}
		if destination != "" && e.Destination == destination {
			return e, false, nil
		}
	}

	// Create new
	entry := WatchlistEntry{
		ID:          GenerateID(),
		Path:        path,
		Destination: destination,
	}
	*entries = append(*entries, entry)

	if err := s.writeLocked(); err != nil {
		return WatchlistEntry{}, false, err
	}
	return entry, true, nil
}

func removeEntryFromSlice(entries []WatchlistEntry, id string) ([]WatchlistEntry, bool) {
	for i, e := range entries {
		if e.ID == id {
			return append(entries[:i], entries[i+1:]...), true
		}
	}
	return entries, false
}

func updateRuleInSlice(entries *[]WatchlistEntry, ruleID string, updated Rule) bool {
	for i := range *entries {
		for j := range (*entries)[i].Rules {
			if (*entries)[i].Rules[j].ID == ruleID {
				(*entries)[i].Rules[j] = updated
				return true
			}
		}
	}
	return false
}

func removeRuleFromSlice(entries *[]WatchlistEntry, ruleID string) bool {
	for i := range *entries {
		for j, r := range (*entries)[i].Rules {
			if r.ID == ruleID {
				(*entries)[i].Rules = append((*entries)[i].Rules[:j], (*entries)[i].Rules[j+1:]...)
				return true
			}
		}
	}
	return false
}

// HasNetworkEntry reports whether the watchlist contains a network entry for the
// given destination (e.g. "github.com:443").
func (s *Store) HasNetworkEntry(destination string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, entry := range s.wl.Network {
		if MatchesNetworkResource(entry.Destination, destination) {
			return true
		}
	}
	return false
}

// HasFileEntry reports whether the watchlist contains a file entry matching the path.
func (s *Store) HasFileEntry(path string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, entry := range s.wl.Files {
		if globMatchPath(entry.Path, path) {
			return true
		}
	}
	return false
}

// LookupRule finds the first matching rule for a given executable accessing a resource.
// It collects candidates from resource-centric entries (files/network) and
// executable-centric entries, then returns the highest-priority match (lowest Order).
func (s *Store) LookupRule(executable, resourceType, resourceValue string) (Rule, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var candidates []Rule

	// 1. Collect from resource-centric entries
	switch resourceType {
	case "file":
		for _, entry := range s.wl.Files {
			if !globMatchPath(entry.Path, resourceValue) {
				continue
			}
			for _, r := range entry.Rules {
				if !r.IsEnabled() || r.IsExpired() {
					continue
				}
				if globMatchPath(r.Executable, executable) {
					candidates = append(candidates, r)
				}
			}
		}
	case "network":
		for _, entry := range s.wl.Network {
			if !MatchesNetworkResource(entry.Destination, resourceValue) {
				continue
			}
			for _, r := range entry.Rules {
				if !r.IsEnabled() || r.IsExpired() {
					continue
				}
				if globMatchPath(r.Executable, executable) {
					candidates = append(candidates, r)
				}
			}
		}
	}

	// 2. Collect from executable-centric entries
	for _, entry := range s.wl.Executables {
		if !globMatchPath(entry.Path, executable) {
			continue
		}
		for _, r := range entry.Rules {
			if !r.IsEnabled() || r.IsExpired() {
				continue
			}
			if r.Type != resourceType {
				continue
			}
			if resourceType == "network" {
				if MatchesNetworkResource(r.Resource, resourceValue) {
					candidates = append(candidates, r)
				}
				continue
			}
			if globMatchPath(r.Resource, resourceValue) {
				candidates = append(candidates, r)
			}
		}
	}

	if len(candidates) == 0 {
		return Rule{}, false
	}

	// 3. Sort by Order (lowest first); Order==0 treated as unset (sorts last)
	sort.SliceStable(candidates, func(i, j int) bool {
		oi, oj := candidates[i].Order, candidates[j].Order
		if oi == 0 && oj == 0 {
			return false
		}
		if oi == 0 {
			return false
		}
		if oj == 0 {
			return true
		}
		return oi < oj
	})

	return candidates[0], true
}

// globMatchPath matches a pattern against a value using glob semantics.
// Exact match is checked first, "*" always matches, tilde is expanded to
// the real home directory, and doublestar.Match handles glob patterns.
func globMatchPath(pattern, value string) bool {
	if pattern == value {
		return true
	}
	if pattern == "*" {
		return true
	}

	// Expand tilde
	if strings.HasPrefix(pattern, "~") {
		home := userctx.RealHomeDir()
		pattern = home + pattern[1:]
	}

	if pattern == value {
		return true
	}

	matched, err := doublestar.Match(pattern, value)
	if err != nil {
		return false
	}
	return matched
}

func copyEntry(e WatchlistEntry) WatchlistEntry {
	c := e
	if len(e.Rules) > 0 {
		c.Rules = make([]Rule, len(e.Rules))
		copy(c.Rules, e.Rules)
	}
	return c
}
