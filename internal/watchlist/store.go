package watchlist

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/victortrac/narc/internal/userctx"
	"gopkg.in/yaml.v3"
)

//go:embed default_watchlist.yaml
var defaultWatchlistYAML []byte

// Store provides thread-safe access to a watchlist persisted as a YAML file.
type Store struct {
	mu            sync.RWMutex
	path          string
	wl            Watchlist
	idx           storeIndex
	lastDiskHash  [32]byte
	hasDiskHash   bool
	cachedYAML    string
	hasCachedYAML bool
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
		s.rebuildIndexLocked()
		return s, nil
	}

	if err := yaml.Unmarshal(data, &s.wl); err != nil {
		return nil, fmt.Errorf("parse watchlist: %w", err)
	}

	if err := s.ensureIDs(); err != nil {
		return nil, err
	}
	if !s.hasDiskHash {
		s.lastDiskHash = sha256.Sum256(data)
		s.hasDiskHash = true
	}
	s.rebuildIndexLocked()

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
	if s.hasCachedYAML {
		text := s.cachedYAML
		s.mu.RUnlock()
		return text, nil
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hasCachedYAML {
		return s.cachedYAML, nil
	}
	data, err := yaml.Marshal(&s.wl)
	if err != nil {
		return "", fmt.Errorf("marshal watchlist: %w", err)
	}
	s.cachedYAML = string(data)
	s.hasCachedYAML = true
	return s.cachedYAML, nil
}

// Snapshot atomically returns a deep copy of the current watchlist along with
// its marshaled YAML representation, reusing cached YAML bytes when unmodified.
func (s *Store) Snapshot() (Watchlist, string, error) {
	s.mu.RLock()
	if s.hasCachedYAML {
		wl := s.copyLocked()
		text := s.cachedYAML
		s.mu.RUnlock()
		return wl, text, nil
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasCachedYAML {
		data, err := yaml.Marshal(&s.wl)
		if err != nil {
			return Watchlist{}, "", fmt.Errorf("marshal watchlist: %w", err)
		}
		s.cachedYAML = string(data)
		s.hasCachedYAML = true
	}
	return s.copyLocked(), s.cachedYAML, nil
}

// Save replaces the in-memory watchlist and persists it to disk.
func (s *Store) Save(wl Watchlist) error {
	if err := validateWatchlist(&wl); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	prev := s.copyLocked()
	prevHash := s.lastDiskHash
	prevHasHash := s.hasDiskHash
	prevYAML := s.cachedYAML
	prevHasYAML := s.hasCachedYAML

	s.wl = copyWatchlist(wl)
	assignMissingIDs(&s.wl)
	if err := s.writeLocked(); err != nil {
		s.wl = prev
		s.lastDiskHash = prevHash
		s.hasDiskHash = prevHasHash
		s.cachedYAML = prevYAML
		s.hasCachedYAML = prevHasYAML
		return err
	}
	s.rebuildIndexLocked()
	return nil
}

// Path returns the filesystem path of the watchlist file.
func (s *Store) Path() string {
	return s.path
}

// SaveText parses a YAML string, replaces the in-memory watchlist, generates
// any missing IDs, and persists to disk.
func (s *Store) SaveText(text string) error {
	var wl Watchlist
	if strings.TrimSpace(text) != "" {
		dec := yaml.NewDecoder(strings.NewReader(text))
		dec.KnownFields(true)
		if err := dec.Decode(&wl); err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("parse watchlist text: %w", err)
		}
	}
	if err := validateWatchlist(&wl); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	prev := s.copyLocked()
	prevHash := s.lastDiskHash
	prevHasHash := s.hasDiskHash
	prevYAML := s.cachedYAML
	prevHasYAML := s.hasCachedYAML

	s.wl = wl
	assignMissingIDs(&s.wl)
	if err := s.writeLocked(); err != nil {
		s.wl = prev
		s.lastDiskHash = prevHash
		s.hasDiskHash = prevHasHash
		s.cachedYAML = prevYAML
		s.hasCachedYAML = prevHasYAML
		return err
	}
	s.rebuildIndexLocked()
	return nil
}

// Reload refreshes the in-memory watchlist from disk.
func (s *Store) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()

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

	prev := s.copyLocked()
	prevHash := s.lastDiskHash
	prevHasHash := s.hasDiskHash
	prevYAML := s.cachedYAML
	prevHasYAML := s.hasCachedYAML

	s.wl = wl
	if assignMissingIDs(&s.wl) {
		if writeErr := s.writeLocked(); writeErr != nil {
			s.wl = prev
			s.lastDiskHash = prevHash
			s.hasDiskHash = prevHasHash
			s.cachedYAML = prevYAML
			s.hasCachedYAML = prevHasYAML
			return writeErr
		}
		s.rebuildIndexLocked()
		return nil
	}
	if err == nil {
		s.lastDiskHash = sha256.Sum256(data)
		s.hasDiskHash = true
	}
	s.cachedYAML = ""
	s.hasCachedYAML = false
	s.rebuildIndexLocked()
	return nil
}

// HasChangedOnDisk reports whether the watchlist file on disk differs from
// the last contents written or loaded by this Store.
func (s *Store) HasChangedOnDisk() (bool, error) {
	data, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return true, nil
		}
		return false, fmt.Errorf("read watchlist: %w", err)
	}
	sum := sha256.Sum256(data)

	s.mu.RLock()
	hasHash := s.hasDiskHash
	lastHash := s.lastDiskHash
	s.mu.RUnlock()

	if !hasHash {
		return true, nil
	}
	return sum != lastHash, nil
}

// DefaultWatchlist returns a watchlist loaded from the embedded
// default_watchlist.yaml file.
func DefaultWatchlist() Watchlist {
	var wl Watchlist
	dec := yaml.NewDecoder(bytes.NewReader(defaultWatchlistYAML))
	dec.KnownFields(true)
	if err := dec.Decode(&wl); err != nil && !errors.Is(err, io.EOF) {
		panic(fmt.Sprintf("parse embedded default_watchlist.yaml: %v", err))
	}
	if err := validateWatchlist(&wl); err != nil {
		panic(fmt.Sprintf("validate embedded default_watchlist.yaml: %v", err))
	}
	return wl
}

// ensureIDs assigns missing IDs and re-saves the file if any were added.
// Caller must not hold mu (or must hold it exclusively).
func (s *Store) ensureIDs() error {
	if assignMissingIDs(&s.wl) {
		return s.writeLocked()
	}
	return nil
}

func collectUsedIDs(wl *Watchlist) map[string]struct{} {
	used := make(map[string]struct{})
	for _, entries := range [][]WatchlistEntry{wl.Files, wl.Network, wl.Executables} {
		for _, e := range entries {
			if e.ID != "" {
				used[e.ID] = struct{}{}
			}
			for _, r := range e.Rules {
				if r.ID != "" {
					used[r.ID] = struct{}{}
				}
			}
		}
	}
	return used
}

func nextUniqueID(used map[string]struct{}) string {
	for {
		id := GenerateID()
		if _, exists := used[id]; !exists {
			used[id] = struct{}{}
			return id
		}
	}
}

func validateRule(r Rule) error {
	if r.Decision != "" && !strings.EqualFold(r.Decision, "allow") && !strings.EqualFold(r.Decision, "deny") {
		return fmt.Errorf("invalid rule decision %q: must be allow or deny", r.Decision)
	}
	if r.Type != "" && r.Type != "file" && r.Type != "network" {
		return fmt.Errorf("invalid rule type %q: must be file or network", r.Type)
	}
	return nil
}

func validateWatchlist(wl *Watchlist) error {
	for _, entries := range [][]WatchlistEntry{wl.Files, wl.Network, wl.Executables} {
		for _, e := range entries {
			for _, r := range e.Rules {
				if err := validateRule(r); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// assignMissingIDs fills in empty IDs on entries and rules. Returns true if
// any ID was generated.
func assignMissingIDs(wl *Watchlist) bool {
	used := collectUsedIDs(wl)
	changed := false
	for i := range wl.Files {
		if wl.Files[i].ID == "" {
			wl.Files[i].ID = nextUniqueID(used)
			changed = true
		}
		for j := range wl.Files[i].Rules {
			if wl.Files[i].Rules[j].ID == "" {
				wl.Files[i].Rules[j].ID = nextUniqueID(used)
				changed = true
			}
		}
	}
	for i := range wl.Network {
		if wl.Network[i].ID == "" {
			wl.Network[i].ID = nextUniqueID(used)
			changed = true
		}
		for j := range wl.Network[i].Rules {
			if wl.Network[i].Rules[j].ID == "" {
				wl.Network[i].Rules[j].ID = nextUniqueID(used)
				changed = true
			}
		}
	}
	for i := range wl.Executables {
		if wl.Executables[i].ID == "" {
			wl.Executables[i].ID = nextUniqueID(used)
			changed = true
		}
		for j := range wl.Executables[i].Rules {
			if wl.Executables[i].Rules[j].ID == "" {
				wl.Executables[i].Rules[j].ID = nextUniqueID(used)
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
	if err := userctx.WriteFileOwnedAtomic(s.path, data, 0600, ".watchlist-*.tmp"); err != nil {
		return fmt.Errorf("write watchlist: %w", err)
	}
	s.lastDiskHash = sha256.Sum256(data)
	s.hasDiskHash = true
	s.cachedYAML = string(data)
	s.hasCachedYAML = true
	return nil
}

// copyLocked returns a deep copy of the watchlist. Caller must hold at least
// a read lock.
func (s *Store) copyLocked() Watchlist {
	return copyWatchlist(s.wl)
}

func copyWatchlist(wl Watchlist) Watchlist {
	out := Watchlist{
		Files:       make([]WatchlistEntry, len(wl.Files)),
		Network:     make([]WatchlistEntry, len(wl.Network)),
		Executables: make([]WatchlistEntry, len(wl.Executables)),
	}
	for i, e := range wl.Files {
		out.Files[i] = copyEntry(e)
	}
	for i, e := range wl.Network {
		out.Network[i] = copyEntry(e)
	}
	for i, e := range wl.Executables {
		out.Executables[i] = copyEntry(e)
	}
	return out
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
	for _, r := range entry.Rules {
		if err := validateRule(r); err != nil {
			return WatchlistEntry{}, err
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	entries := s.sectionEntries(section)
	if entries == nil {
		return WatchlistEntry{}, errInvalidSection
	}

	prev := s.copyLocked()
	prevHash := s.lastDiskHash
	prevHasHash := s.hasDiskHash
	prevYAML := s.cachedYAML
	prevHasYAML := s.hasCachedYAML

	cloned := copyEntry(entry)
	used := collectUsedIDs(&s.wl)
	if cloned.ID == "" {
		cloned.ID = nextUniqueID(used)
	} else {
		used[cloned.ID] = struct{}{}
	}
	for i := range cloned.Rules {
		if cloned.Rules[i].ID == "" {
			cloned.Rules[i].ID = nextUniqueID(used)
		} else {
			used[cloned.Rules[i].ID] = struct{}{}
		}
	}

	*entries = append(*entries, cloned)

	if err := s.writeLocked(); err != nil {
		s.wl = prev
		s.lastDiskHash = prevHash
		s.hasDiskHash = prevHasHash
		s.cachedYAML = prevYAML
		s.hasCachedYAML = prevHasYAML
		return WatchlistEntry{}, err
	}
	s.rebuildIndexLocked()
	return copyEntry(cloned), nil
}

// RemoveEntry removes an entry by ID from the given section.
func (s *Store) RemoveEntry(section, entryID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries := s.sectionEntries(section)
	if entries == nil {
		return errInvalidSection
	}

	targetIdx := -1
	for i, e := range *entries {
		if e.ID == entryID {
			targetIdx = i
			break
		}
	}
	if targetIdx < 0 {
		return fmt.Errorf("entry %s not found in section %s", entryID, section)
	}

	prev := s.copyLocked()
	prevHash := s.lastDiskHash
	prevHasHash := s.hasDiskHash
	prevYAML := s.cachedYAML
	prevHasYAML := s.hasCachedYAML

	*entries = append((*entries)[:targetIdx], (*entries)[targetIdx+1:]...)

	if err := s.writeLocked(); err != nil {
		s.wl = prev
		s.lastDiskHash = prevHash
		s.hasDiskHash = prevHasHash
		s.cachedYAML = prevYAML
		s.hasCachedYAML = prevHasYAML
		return err
	}
	s.rebuildIndexLocked()
	return nil
}

// AddRule adds a rule to the entry identified by entryID within the given section.
// If an existing rule on the entry matches the same executable (for resource-centric
// entries) or the same resource+type (for executable-centric entries), the existing
// rule's decision is updated instead of creating a duplicate.
func (s *Store) AddRule(section, entryID string, rule Rule) (Rule, error) {
	if err := validateRule(rule); err != nil {
		return Rule{}, err
	}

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

		prev := s.copyLocked()
		prevHash := s.lastDiskHash
		prevHasHash := s.hasDiskHash
		prevYAML := s.cachedYAML
		prevHasYAML := s.hasCachedYAML

		applied := s.addRuleToEntryLocked(section, &(*entries)[i], rule)
		if err := s.writeLocked(); err != nil {
			s.wl = prev
			s.lastDiskHash = prevHash
			s.hasDiskHash = prevHasHash
			s.cachedYAML = prevYAML
			s.hasCachedYAML = prevHasYAML
			return Rule{}, err
		}
		s.rebuildIndexLocked()
		return cloneRule(applied), nil
	}

	return Rule{}, fmt.Errorf("entry %s not found in section %s", entryID, section)
}

func (s *Store) addRuleToEntryLocked(section string, entry *WatchlistEntry, rule Rule) Rule {
	cloned := cloneRule(rule)
	if cloned.Order < 0 {
		cloned.Order = 0
	}

	// Compute maxOrder across all existing rules in this entry first.
	maxOrder := 0
	for j := range entry.Rules {
		if ord := effectiveRuleOrder(entry.Rules[j].Order); ord > maxOrder {
			maxOrder = ord
		}
	}

	// Check for an existing rule that covers the same scope.
	for j := range entry.Rules {
		existing := &entry.Rules[j]
		if rulesOverlap(section, existing, &cloned) {
			existing.Decision = cloned.Decision
			existing.Expires = cloned.Expires
			existing.NoTaint = cloned.NoTaint
			existing.Enabled = cloned.Enabled
			if cloned.Order > 0 {
				existing.Order = cloned.Order
			} else if maxOrder > 0 {
				existing.Order = maxOrder + 1
			}
			return *existing
		}
	}

	if cloned.ID == "" {
		used := collectUsedIDs(&s.wl)
		cloned.ID = nextUniqueID(used)
	}
	if cloned.Order == 0 && maxOrder > 0 {
		cloned.Order = maxOrder + 1
	}
	entry.Rules = append(entry.Rules, cloned)
	return cloned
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
	if err := validateRule(updated); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	slicePtr, entryIdx, ruleIdx := s.findRuleLocationLocked(ruleID)
	if slicePtr == nil {
		return fmt.Errorf("rule %s not found", ruleID)
	}

	prev := s.copyLocked()
	prevHash := s.lastDiskHash
	prevHasHash := s.hasDiskHash
	prevYAML := s.cachedYAML
	prevHasYAML := s.hasCachedYAML

	existing := (*slicePtr)[entryIdx].Rules[ruleIdx]
	next := cloneRule(updated)
	next.ID = ruleID // preserve original ID
	if next.Order == 0 {
		next.Order = existing.Order
	} else if next.Order < 0 {
		next.Order = 0
	}
	(*slicePtr)[entryIdx].Rules[ruleIdx] = next

	if err := s.writeLocked(); err != nil {
		s.wl = prev
		s.lastDiskHash = prevHash
		s.hasDiskHash = prevHasHash
		s.cachedYAML = prevYAML
		s.hasCachedYAML = prevHasYAML
		return err
	}
	s.rebuildIndexLocked()
	return nil
}

// ReorderRules sets the Order field on rules within a specific entry based on
// the provided ordered list of rule IDs. Rules are assigned Order values 1..N
// matching their position in ruleIDs. Any rules not in ruleIDs have Order reset to 0.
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

		prev := s.copyLocked()
		prevHash := s.lastDiskHash
		prevHasHash := s.hasDiskHash
		prevYAML := s.cachedYAML
		prevHasYAML := s.hasCachedYAML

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
		orderPos := 0
		for _, id := range ruleIDs {
			if r, ok := rulesByID[id]; ok {
				orderPos++
				r.Order = orderPos
				reordered = append(reordered, r)
				delete(rulesByID, id)
			}
		}
		// Append any rules not in ruleIDs (preserve their relative order, reset Order to 0).
		for _, r := range rules {
			if _, ok := rulesByID[r.ID]; ok {
				r.Order = 0
				remaining = append(remaining, r)
				delete(rulesByID, r.ID)
			}
		}
		reordered = append(reordered, remaining...)

		(*entries)[i].Rules = reordered
		if err := s.writeLocked(); err != nil {
			s.wl = prev
			s.lastDiskHash = prevHash
			s.hasDiskHash = prevHasHash
			s.cachedYAML = prevYAML
			s.hasCachedYAML = prevHasYAML
			return err
		}
		s.rebuildIndexLocked()
		return nil
	}

	return fmt.Errorf("entry %s not found in section %s", entryID, section)
}

// RemoveRule finds and removes a rule by its globally unique ID across all sections.
func (s *Store) RemoveRule(ruleID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	slicePtr, entryIdx, ruleIdx := s.findRuleLocationLocked(ruleID)
	if slicePtr == nil {
		return fmt.Errorf("rule %s not found", ruleID)
	}

	prev := s.copyLocked()
	prevHash := s.lastDiskHash
	prevHasHash := s.hasDiskHash
	prevYAML := s.cachedYAML
	prevHasYAML := s.hasCachedYAML

	rules := (*slicePtr)[entryIdx].Rules
	(*slicePtr)[entryIdx].Rules = append(rules[:ruleIdx], rules[ruleIdx+1:]...)

	if err := s.writeLocked(); err != nil {
		s.wl = prev
		s.lastDiskHash = prevHash
		s.hasDiskHash = prevHasHash
		s.cachedYAML = prevYAML
		s.hasCachedYAML = prevHasYAML
		return err
	}
	s.rebuildIndexLocked()
	return nil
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
			return copyEntry(e), false, nil
		}
		if destination != "" && e.Destination == destination {
			return copyEntry(e), false, nil
		}
	}

	prev := s.copyLocked()
	prevHash := s.lastDiskHash
	prevHasHash := s.hasDiskHash
	prevYAML := s.cachedYAML
	prevHasYAML := s.hasCachedYAML

	used := collectUsedIDs(&s.wl)
	entry := WatchlistEntry{
		ID:          nextUniqueID(used),
		Path:        path,
		Destination: destination,
	}
	*entries = append(*entries, entry)

	if err := s.writeLocked(); err != nil {
		s.wl = prev
		s.lastDiskHash = prevHash
		s.hasDiskHash = prevHasHash
		s.cachedYAML = prevYAML
		s.hasCachedYAML = prevHasYAML
		return WatchlistEntry{}, false, err
	}
	s.rebuildIndexLocked()
	return copyEntry(entry), true, nil
}

// FindOrCreateEntryAndAddRule atomically finds or creates an entry in section
// and adds/updates rule on it in a single lock acquisition and single disk write.
// Returns (entry, rule, entryCreated, error).
func (s *Store) FindOrCreateEntryAndAddRule(section, path, destination string, rule Rule) (WatchlistEntry, Rule, bool, error) {
	if err := validateRule(rule); err != nil {
		return WatchlistEntry{}, Rule{}, false, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	entries := s.sectionEntries(section)
	if entries == nil {
		return WatchlistEntry{}, Rule{}, false, errInvalidSection
	}

	prev := s.copyLocked()
	prevHash := s.lastDiskHash
	prevHasHash := s.hasDiskHash
	prevYAML := s.cachedYAML
	prevHasYAML := s.hasCachedYAML

	entryIdx := -1
	for i, e := range *entries {
		if path != "" && e.Path == path {
			entryIdx = i
			break
		}
		if destination != "" && e.Destination == destination {
			entryIdx = i
			break
		}
	}

	created := false
	if entryIdx < 0 {
		used := collectUsedIDs(&s.wl)
		entry := WatchlistEntry{
			ID:          nextUniqueID(used),
			Path:        path,
			Destination: destination,
		}
		*entries = append(*entries, entry)
		entryIdx = len(*entries) - 1
		created = true
	}

	applied := s.addRuleToEntryLocked(section, &(*entries)[entryIdx], rule)
	if err := s.writeLocked(); err != nil {
		s.wl = prev
		s.lastDiskHash = prevHash
		s.hasDiskHash = prevHasHash
		s.cachedYAML = prevYAML
		s.hasCachedYAML = prevHasYAML
		return WatchlistEntry{}, Rule{}, false, err
	}
	s.rebuildIndexLocked()
	return copyEntry((*entries)[entryIdx]), cloneRule(applied), created, nil
}

func (s *Store) findRuleLocationLocked(ruleID string) (*[]WatchlistEntry, int, int) {
	for _, entries := range []*[]WatchlistEntry{&s.wl.Files, &s.wl.Network, &s.wl.Executables} {
		for i := range *entries {
			for j := range (*entries)[i].Rules {
				if (*entries)[i].Rules[j].ID == ruleID {
					return entries, i, j
				}
			}
		}
	}
	return nil, -1, -1
}

type compiledPathPattern struct {
	raw           string
	clean         string
	slashClean    string
	resolved      string
	slashResolved string
	isWildcardAll bool
	isGlob        bool
	spec          patternSpecificity
}

type compiledNetworkPattern struct {
	host       string
	port       uint16
	valid      bool
	isWildcard bool
	isGlob     bool
	isIP       bool
	spec       patternSpecificity
}

type compiledFileEntry struct {
	pat       compiledPathPattern
	ruleExecs []compiledPathPattern
}

type compiledNetEntry struct {
	pat       compiledNetworkPattern
	ruleExecs []compiledPathPattern
}

type compiledExeEntry struct {
	pat          compiledPathPattern
	ruleResPaths []compiledPathPattern
	ruleResNets  []compiledNetworkPattern
}

type storeIndex struct {
	fileEntries        []compiledFileEntry
	fileExact          map[string][]int
	fileGlobs          []int
	fileWithRulesExact map[string][]int
	fileWithRulesGlobs []int

	netEntries        []compiledNetEntry
	netExact          map[string][]int
	netGlobs          []int
	netWithRulesExact map[string][]int
	netWithRulesGlobs []int

	exeEntries        []compiledExeEntry
	exeWithRulesExact map[string][]int
	exeWithRulesGlobs []int
}

type lookupPath struct {
	raw           string
	clean         string
	slashClean    string
	evalDone      bool
	hasResolved   bool
	resolved      string
	slashResolved string
}

func newLookupPath(raw, home string) lookupPath {
	if raw == "" {
		return lookupPath{}
	}
	clean := filepath.Clean(expandTildePathWithHome(raw, home))
	return lookupPath{
		raw:        raw,
		clean:      clean,
		slashClean: filepath.ToSlash(clean),
	}
}

func (lp *lookupPath) ensureResolved() {
	if lp.evalDone || lp.clean == "" {
		return
	}
	lp.evalDone = true
	if filepath.IsAbs(lp.clean) {
		if rv, err := filepath.EvalSymlinks(lp.clean); err == nil {
			rv = filepath.Clean(rv)
			if rv != lp.clean {
				lp.resolved = rv
				lp.slashResolved = filepath.ToSlash(rv)
				lp.hasResolved = true
			}
		}
	}
}

func compilePathPattern(pattern, home string) compiledPathPattern {
	if pattern == "" {
		return compiledPathPattern{}
	}
	if pattern == "*" || pattern == "**" {
		return compiledPathPattern{
			raw:           pattern,
			clean:         pattern,
			slashClean:    pattern,
			isWildcardAll: true,
			isGlob:        true,
			spec:          patternSpecificity{class: 0, staticLen: 0},
		}
	}
	clean := filepath.Clean(expandTildePathWithHome(pattern, home))
	slashClean := filepath.ToSlash(clean)
	isGlob := strings.ContainsAny(clean, "*?[{")
	cp := compiledPathPattern{
		raw:        pattern,
		clean:      clean,
		slashClean: slashClean,
		isGlob:     isGlob,
		spec:       pathPatternSpecificityFromSlash(slashClean, isGlob),
	}
	if rp, ok := canonicalizePatternBestEffort(clean); ok {
		cp.resolved = rp
		cp.slashResolved = filepath.ToSlash(rp)
	}
	return cp
}

func (p *compiledPathPattern) matches(val *lookupPath) bool {
	if p.raw == "" || val.clean == "" {
		return false
	}
	if p.isWildcardAll {
		return true
	}
	if !p.isGlob {
		if p.clean == val.clean {
			return true
		}
		if p.resolved != "" && p.resolved == val.clean {
			return true
		}
		val.ensureResolved()
		if val.hasResolved {
			if p.clean == val.resolved {
				return true
			}
			if p.resolved != "" && p.resolved == val.resolved {
				return true
			}
		}
		return false
	}
	if matchSlashGlob(p.slashClean, val.slashClean) {
		return true
	}
	if p.slashResolved != "" && matchSlashGlob(p.slashResolved, val.slashClean) {
		return true
	}
	val.ensureResolved()
	if val.hasResolved {
		if matchSlashGlob(p.slashClean, val.slashResolved) {
			return true
		}
		if p.slashResolved != "" && matchSlashGlob(p.slashResolved, val.slashResolved) {
			return true
		}
	}
	return false
}

func matchSlashGlob(slashPattern, slashValue string) bool {
	if slashPattern == slashValue {
		return true
	}
	matched, err := doublestar.Match(slashPattern, slashValue)
	return err == nil && matched
}

func compileNetworkPattern(pattern string) compiledNetworkPattern {
	host, port, ok := ParseNetworkResource(pattern)
	if !ok {
		return compiledNetworkPattern{}
	}
	isWildcard := host == "*" || host == "**"
	isIP := !isWildcard && net.ParseIP(host) != nil
	isGlob := !isWildcard && !isIP && strings.ContainsAny(host, "*?[{")
	return compiledNetworkPattern{
		host:       host,
		port:       port,
		valid:      true,
		isWildcard: isWildcard,
		isGlob:     isGlob,
		isIP:       isIP,
		spec:       networkPatternSpecificityFromParsed(host, port),
	}
}

func (p *compiledNetworkPattern) matches(valHost string, valPort uint16) bool {
	if !p.valid {
		return false
	}
	if p.port != 0 && p.port != valPort {
		return false
	}
	if p.isWildcard || p.host == valHost {
		return true
	}
	if p.isIP || !p.isGlob {
		return false
	}
	matched, err := doublestar.Match(p.host, valHost)
	return err == nil && matched
}

func addPathIndex(exactMap map[string][]int, globList *[]int, idx int, pat *compiledPathPattern) {
	if pat.raw == "" {
		return
	}
	if pat.isGlob {
		*globList = append(*globList, idx)
		return
	}
	exactMap[pat.clean] = append(exactMap[pat.clean], idx)
	if pat.resolved != "" && pat.resolved != pat.clean {
		exactMap[pat.resolved] = append(exactMap[pat.resolved], idx)
	}
}

func addNetIndex(exactMap map[string][]int, globList *[]int, idx int, pat *compiledNetworkPattern) {
	if !pat.valid {
		return
	}
	if pat.isWildcard || pat.isGlob {
		*globList = append(*globList, idx)
		return
	}
	exactMap[pat.host] = append(exactMap[pat.host], idx)
}

func (s *Store) rebuildIndexLocked() {
	home := userctx.RealHomeDir()
	idx := storeIndex{
		fileEntries:        make([]compiledFileEntry, len(s.wl.Files)),
		fileExact:          make(map[string][]int, len(s.wl.Files)),
		fileWithRulesExact: make(map[string][]int),
		netEntries:         make([]compiledNetEntry, len(s.wl.Network)),
		netExact:           make(map[string][]int, len(s.wl.Network)),
		netWithRulesExact:  make(map[string][]int),
		exeEntries:         make([]compiledExeEntry, len(s.wl.Executables)),
		exeWithRulesExact:  make(map[string][]int),
	}

	for i, entry := range s.wl.Files {
		pat := compilePathPattern(entry.Path, home)
		var ruleExecs []compiledPathPattern
		if len(entry.Rules) > 0 {
			ruleExecs = make([]compiledPathPattern, len(entry.Rules))
			for j, r := range entry.Rules {
				ruleExecs[j] = compilePathPattern(r.Executable, home)
			}
			addPathIndex(idx.fileWithRulesExact, &idx.fileWithRulesGlobs, i, &pat)
		}
		idx.fileEntries[i] = compiledFileEntry{pat: pat, ruleExecs: ruleExecs}
		addPathIndex(idx.fileExact, &idx.fileGlobs, i, &pat)
	}

	for i, entry := range s.wl.Network {
		pat := compileNetworkPattern(entry.Destination)
		var ruleExecs []compiledPathPattern
		if len(entry.Rules) > 0 {
			ruleExecs = make([]compiledPathPattern, len(entry.Rules))
			for j, r := range entry.Rules {
				ruleExecs[j] = compilePathPattern(r.Executable, home)
			}
			addNetIndex(idx.netWithRulesExact, &idx.netWithRulesGlobs, i, &pat)
		}
		idx.netEntries[i] = compiledNetEntry{pat: pat, ruleExecs: ruleExecs}
		addNetIndex(idx.netExact, &idx.netGlobs, i, &pat)
	}

	for i, entry := range s.wl.Executables {
		pat := compilePathPattern(entry.Path, home)
		var ruleResPaths []compiledPathPattern
		var ruleResNets []compiledNetworkPattern
		if len(entry.Rules) > 0 {
			ruleResPaths = make([]compiledPathPattern, len(entry.Rules))
			ruleResNets = make([]compiledNetworkPattern, len(entry.Rules))
			for j, r := range entry.Rules {
				if r.Type == "network" {
					ruleResNets[j] = compileNetworkPattern(r.Resource)
				} else if r.Type == "file" {
					ruleResPaths[j] = compilePathPattern(r.Resource, home)
				}
			}
			addPathIndex(idx.exeWithRulesExact, &idx.exeWithRulesGlobs, i, &pat)
		}
		idx.exeEntries[i] = compiledExeEntry{
			pat:          pat,
			ruleResPaths: ruleResPaths,
			ruleResNets:  ruleResNets,
		}
	}

	s.idx = idx
}

// HasNetworkEntry reports whether the watchlist contains a network entry for the
// given destination (e.g. "github.com:443").
func (s *Store) HasNetworkEntry(destination string) bool {
	valHost, valPort, ok := ParseNetworkResource(destination)
	if !ok {
		return false
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, idx := range s.idx.netExact[valHost] {
		if s.idx.netEntries[idx].pat.matches(valHost, valPort) {
			return true
		}
	}
	for _, idx := range s.idx.netGlobs {
		if s.idx.netEntries[idx].pat.matches(valHost, valPort) {
			return true
		}
	}
	return false
}

// HasFileEntry reports whether the watchlist contains a file entry matching the path.
func (s *Store) HasFileEntry(path string) bool {
	if path == "" {
		return false
	}
	home := ""
	if path == "~" || strings.HasPrefix(path, "~/") {
		home = userctx.RealHomeDir()
	}
	val := newLookupPath(path, home)

	s.mu.RLock()
	defer s.mu.RUnlock()

	if len(s.idx.fileExact[val.clean]) > 0 {
		return true
	}
	if len(s.idx.fileExact) > 0 {
		val.ensureResolved()
		if val.hasResolved && len(s.idx.fileExact[val.resolved]) > 0 {
			return true
		}
	}
	for _, idx := range s.idx.fileGlobs {
		if s.idx.fileEntries[idx].pat.matches(&val) {
			return true
		}
	}
	return false
}

type patternSpecificity struct {
	class     int // higher is more specific
	staticLen int
}

func (a patternSpecificity) atLeastAsSpecificAs(b patternSpecificity) bool {
	if a.class != b.class {
		return a.class > b.class
	}
	return a.staticLen >= b.staticLen
}

func betterSpec(a patternSpecificity, aIdx int, b patternSpecificity, bIdx int) bool {
	if a.class != b.class {
		return a.class > b.class
	}
	if a.staticLen != b.staticLen {
		return a.staticLen > b.staticLen
	}
	return aIdx >= bIdx
}

func pathPatternSpecificity(pattern string) patternSpecificity {
	p := filepath.ToSlash(filepath.Clean(expandTildePath(pattern)))
	return pathPatternSpecificityFromSlash(p, strings.ContainsAny(p, "*?[{"))
}

func pathPatternSpecificityFromSlash(p string, isGlob bool) patternSpecificity {
	if p == "*" || p == "**" || p == "/**" {
		return patternSpecificity{class: 0, staticLen: 0}
	}
	if !isGlob {
		return patternSpecificity{class: 3, staticLen: len(p)}
	}
	staticLen := 0
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '*', '?', '[', ']', '{', '}':
		default:
			staticLen++
		}
	}
	if strings.Contains(p, "**") {
		return patternSpecificity{class: 1, staticLen: staticLen}
	}
	return patternSpecificity{class: 2, staticLen: staticLen}
}

func networkPatternSpecificity(pattern string) patternSpecificity {
	host, port, ok := ParseNetworkResource(pattern)
	if !ok {
		return patternSpecificity{class: 0, staticLen: 0}
	}
	return networkPatternSpecificityFromParsed(host, port)
}

func networkPatternSpecificityFromParsed(host string, port uint16) patternSpecificity {
	if host == "*" || host == "**" {
		if port != 0 {
			return patternSpecificity{class: 1, staticLen: 1}
		}
		return patternSpecificity{class: 0, staticLen: 0}
	}
	staticLen := 0
	for i := 0; i < len(host); i++ {
		switch host[i] {
		case '*', '?', '[', ']', '{', '}':
		default:
			staticLen++
		}
	}
	class := 2
	if !strings.ContainsAny(host, "*?[{") {
		class = 3
	}
	if port != 0 {
		class++
	}
	return patternSpecificity{class: class, staticLen: staticLen}
}

func pickEntryWinningRule(rules []Rule) (Rule, bool) {
	if len(rules) == 0 {
		return Rule{}, false
	}
	sortRulesForEvaluation(rules)
	return rules[len(rules)-1], true
}

// LookupRule finds the highest-priority matching rule for a given executable
// accessing a resource. Ordering is evaluated per entry (so a broad entry's
// per-entry Order never overrides a more specific entry's rules), with more
// specific entries taking precedence within a section and executable-centric
// entries evaluated after resource-centric entries.
func (s *Store) LookupRule(executable, resourceType, resourceValue string) (Rule, bool) {
	home := ""
	if executable == "~" || strings.HasPrefix(executable, "~/") ||
		(resourceType == "file" && (resourceValue == "~" || strings.HasPrefix(resourceValue, "~/"))) {
		home = userctx.RealHomeDir()
	}
	execVal := newLookupPath(executable, home)

	var resVal lookupPath
	var netHost string
	var netPort uint16
	var netOK bool
	if resourceType == "file" {
		resVal = newLookupPath(resourceValue, home)
	} else if resourceType == "network" {
		netHost, netPort, netOK = ParseNetworkResource(resourceValue)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	var (
		hasResWinner     bool
		resWinner        Rule
		resWinnerSpec    patternSpecificity
		resWinnerEntryIx int
	)

	// 1. Evaluate resource-centric entries (files/network) — skipping entries with 0 rules via index.
	switch resourceType {
	case "file":
		if resVal.clean != "" && (len(s.idx.fileWithRulesExact) > 0 || len(s.idx.fileWithRulesGlobs) > 0) {
			evalFileEntry := func(entryIdx int) {
				entry := s.wl.Files[entryIdx]
				ce := &s.idx.fileEntries[entryIdx]
				var matched []Rule
				for j, r := range entry.Rules {
					if !r.IsEnabled() || r.IsExpired() {
						continue
					}
					if ce.ruleExecs[j].matches(&execVal) {
						matched = append(matched, r)
					}
				}
				if winner, ok := pickEntryWinningRule(matched); ok {
					spec := ce.pat.spec
					if !hasResWinner || betterSpec(spec, entryIdx, resWinnerSpec, resWinnerEntryIx) {
						resWinner = winner
						resWinnerSpec = spec
						resWinnerEntryIx = entryIdx
						hasResWinner = true
					}
				}
			}
			for _, entryIdx := range s.idx.fileWithRulesExact[resVal.clean] {
				evalFileEntry(entryIdx)
			}
			if len(s.idx.fileWithRulesExact) > 0 {
				resVal.ensureResolved()
				if resVal.hasResolved {
					for _, entryIdx := range s.idx.fileWithRulesExact[resVal.resolved] {
						evalFileEntry(entryIdx)
					}
				}
			}
			for _, entryIdx := range s.idx.fileWithRulesGlobs {
				if s.idx.fileEntries[entryIdx].pat.matches(&resVal) {
					evalFileEntry(entryIdx)
				}
			}
		}
	case "network":
		if netOK && (len(s.idx.netWithRulesExact) > 0 || len(s.idx.netWithRulesGlobs) > 0) {
			evalNetEntry := func(entryIdx int) {
				entry := s.wl.Network[entryIdx]
				ce := &s.idx.netEntries[entryIdx]
				if !ce.pat.matches(netHost, netPort) {
					return
				}
				var matched []Rule
				for j, r := range entry.Rules {
					if !r.IsEnabled() || r.IsExpired() {
						continue
					}
					if ce.ruleExecs[j].matches(&execVal) {
						matched = append(matched, r)
					}
				}
				if winner, ok := pickEntryWinningRule(matched); ok {
					spec := ce.pat.spec
					if !hasResWinner || betterSpec(spec, entryIdx, resWinnerSpec, resWinnerEntryIx) {
						resWinner = winner
						resWinnerSpec = spec
						resWinnerEntryIx = entryIdx
						hasResWinner = true
					}
				}
			}
			for _, entryIdx := range s.idx.netWithRulesExact[netHost] {
				evalNetEntry(entryIdx)
			}
			for _, entryIdx := range s.idx.netWithRulesGlobs {
				evalNetEntry(entryIdx)
			}
		}
	}

	// 2. Evaluate executable-centric entries — skipping entries with 0 rules via index.
	var (
		hasExeWinner     bool
		exeWinner        Rule
		exeWinnerSpec    patternSpecificity
		exeWinnerEntryIx int
	)
	if execVal.clean != "" && (len(s.idx.exeWithRulesExact) > 0 || len(s.idx.exeWithRulesGlobs) > 0) {
		evalExeEntry := func(entryIdx int) {
			entry := s.wl.Executables[entryIdx]
			ce := &s.idx.exeEntries[entryIdx]
			var matched []Rule
			for j, r := range entry.Rules {
				if !r.IsEnabled() || r.IsExpired() {
					continue
				}
				if r.Type != resourceType {
					continue
				}
				if resourceType == "network" {
					if netOK && ce.ruleResNets[j].matches(netHost, netPort) {
						matched = append(matched, r)
					}
					continue
				}
				if ce.ruleResPaths[j].matches(&resVal) {
					matched = append(matched, r)
				}
			}
			if winner, ok := pickEntryWinningRule(matched); ok {
				spec := ce.pat.spec
				if !hasExeWinner || betterSpec(spec, entryIdx, exeWinnerSpec, exeWinnerEntryIx) {
					exeWinner = winner
					exeWinnerSpec = spec
					exeWinnerEntryIx = entryIdx
					hasExeWinner = true
				}
			}
		}
		for _, entryIdx := range s.idx.exeWithRulesExact[execVal.clean] {
			evalExeEntry(entryIdx)
		}
		if len(s.idx.exeWithRulesExact) > 0 {
			execVal.ensureResolved()
			if execVal.hasResolved {
				for _, entryIdx := range s.idx.exeWithRulesExact[execVal.resolved] {
					evalExeEntry(entryIdx)
				}
			}
		}
		for _, entryIdx := range s.idx.exeWithRulesGlobs {
			if s.idx.exeEntries[entryIdx].pat.matches(&execVal) {
				evalExeEntry(entryIdx)
			}
		}
	}

	if hasExeWinner {
		return cloneRule(exeWinner), true
	}
	if hasResWinner {
		return cloneRule(resWinner), true
	}
	return Rule{}, false
}

// ShouldSkipTaint reports whether executable reading filePath matches an allow
// rule with NoTaint enabled.
func (s *Store) ShouldSkipTaint(executable, filePath string) bool {
	rule, found := s.LookupRule(executable, "file", filePath)
	if !found {
		return false
	}
	return strings.EqualFold(rule.Decision, "allow") && rule.NoTaint
}

func expandTildePath(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		return expandTildePathWithHome(p, userctx.RealHomeDir())
	}
	return p
}

func expandTildePathWithHome(p, home string) string {
	if p == "~" {
		if home != "" {
			return filepath.Clean(home)
		}
		return p
	}
	if strings.HasPrefix(p, "~/") {
		if home != "" {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func canonicalizePatternBestEffort(cleanPattern string) (string, bool) {
	if !filepath.IsAbs(cleanPattern) {
		return "", false
	}
	if !strings.ContainsAny(cleanPattern, "*?[{") {
		resolved, err := filepath.EvalSymlinks(cleanPattern)
		if err != nil {
			return "", false
		}
		resolved = filepath.Clean(resolved)
		return resolved, resolved != cleanPattern
	}
	staticRoot := filepath.Clean(globStaticRoot(cleanPattern))
	if staticRoot == "" || staticRoot == "/" || staticRoot == "." {
		return "", false
	}
	resolvedRoot, err := filepath.EvalSymlinks(staticRoot)
	if err != nil {
		return "", false
	}
	resolvedRoot = filepath.Clean(resolvedRoot)
	if resolvedRoot == staticRoot {
		return "", false
	}
	rel, err := filepath.Rel(staticRoot, cleanPattern)
	if err != nil {
		return "", false
	}
	return filepath.Clean(filepath.Join(resolvedRoot, rel)), true
}

func matchCleanPath(cleanPattern, cleanValue string) bool {
	if cleanPattern == cleanValue {
		return true
	}
	if !strings.ContainsAny(cleanPattern, "*?[{") {
		return false
	}
	matched, err := doublestar.Match(filepath.ToSlash(cleanPattern), filepath.ToSlash(cleanValue))
	return err == nil && matched
}

// globMatchPath matches a pattern against a value using glob semantics.
// Empty patterns never match. "*" and "**" match any non-empty value. Tilde
// (~ or ~/) is expanded to the real home directory, paths are cleaned, and
// symlinks are canonicalized on a best-effort basis if literal matching fails.
func globMatchPath(pattern, value string) bool {
	if pattern == "" || value == "" {
		return false
	}
	if pattern == "*" || pattern == "**" {
		return true
	}

	cleanPattern := filepath.Clean(expandTildePath(pattern))
	cleanValue := filepath.Clean(expandTildePath(value))

	if matchCleanPath(cleanPattern, cleanValue) {
		return true
	}

	// Best-effort symlink canonicalization (e.g. /bin/curl -> /usr/bin/curl).
	var resolvedValue string
	var hasResolvedValue bool
	if filepath.IsAbs(cleanValue) {
		if rv, err := filepath.EvalSymlinks(cleanValue); err == nil {
			rv = filepath.Clean(rv)
			if rv != cleanValue {
				resolvedValue = rv
				hasResolvedValue = true
				if matchCleanPath(cleanPattern, resolvedValue) {
					return true
				}
			}
		}
	}

	if resolvedPattern, ok := canonicalizePatternBestEffort(cleanPattern); ok {
		if matchCleanPath(resolvedPattern, cleanValue) {
			return true
		}
		if hasResolvedValue && matchCleanPath(resolvedPattern, resolvedValue) {
			return true
		}
	}

	return false
}

func cloneRule(r Rule) Rule {
	c := r
	if r.Enabled != nil {
		v := *r.Enabled
		c.Enabled = &v
	}
	if r.Expires != nil {
		t := *r.Expires
		c.Expires = &t
	}
	return c
}

func copyEntry(e WatchlistEntry) WatchlistEntry {
	c := e
	if len(e.Rules) > 0 {
		c.Rules = make([]Rule, len(e.Rules))
		for i, r := range e.Rules {
			c.Rules[i] = cloneRule(r)
		}
	}
	return c
}
