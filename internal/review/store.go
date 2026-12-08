package review

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/victortrac/narc/internal/userctx"
)

type SilenceRule struct {
	ID            string    `json:"id"`
	Executable    string    `json:"executable"`
	ResourceType  string    `json:"resource_type"`
	ResourceValue string    `json:"resource_value"`
	CreatedAt     time.Time `json:"created_at"`
}

type ruleTuple struct {
	executable    string
	resourceType  string
	resourceValue string
}

type Store struct {
	writeMu sync.Mutex
	mu      sync.RWMutex
	rules   map[ruleTuple]SilenceRule
	byID    map[string]ruleTuple
	path    string
}

func NewStore(path string) (*Store, error) {
	s := &Store{
		rules: make(map[ruleTuple]SilenceRule),
		byID:  make(map[string]ruleTuple),
		path:  path,
	}

	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}

	var rules []SilenceRule
	if err := json.Unmarshal(data, &rules); err != nil {
		return nil, err
	}
	for _, rule := range rules {
		normalized, ok := normalizeResource(rule.ResourceType, rule.ResourceValue)
		if !ok {
			continue
		}
		rule.ResourceType = normalized.rtype
		rule.ResourceValue = normalized.rvalue
		tuple := ruleTuple{
			executable:    rule.Executable,
			resourceType:  rule.ResourceType,
			resourceValue: rule.ResourceValue,
		}
		if rule.ID == "" {
			rule.ID = ruleKey(rule.Executable, rule.ResourceType, rule.ResourceValue)
		}
		s.rules[tuple] = rule
		s.byID[rule.ID] = tuple
	}
	return s, nil
}

func (s *Store) AddExact(executable, resourceType, resourceValue string) (SilenceRule, error) {
	normalized, ok := normalizeResource(resourceType, resourceValue)
	if !ok {
		return SilenceRule{}, errors.New("invalid resource")
	}

	tuple := ruleTuple{
		executable:    executable,
		resourceType:  normalized.rtype,
		resourceValue: normalized.rvalue,
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	s.mu.Lock()
	if existing, ok := s.rules[tuple]; ok {
		s.mu.Unlock()
		return existing, nil
	}

	rule := SilenceRule{
		ID:            ruleKey(executable, normalized.rtype, normalized.rvalue),
		Executable:    executable,
		ResourceType:  normalized.rtype,
		ResourceValue: normalized.rvalue,
		CreatedAt:     time.Now(),
	}
	s.rules[tuple] = rule
	s.byID[rule.ID] = tuple
	snapshot := s.sortedRulesLocked()
	s.mu.Unlock()

	if err := s.saveSnapshot(snapshot); err != nil {
		s.mu.Lock()
		delete(s.rules, tuple)
		delete(s.byID, rule.ID)
		s.mu.Unlock()
		return SilenceRule{}, err
	}
	return rule, nil
}

func (s *Store) IsSilenced(executable, resourceType, resourceValue string) bool {
	normalized, ok := normalizeResource(resourceType, resourceValue)
	if !ok {
		return false
	}

	tuple := ruleTuple{
		executable:    executable,
		resourceType:  normalized.rtype,
		resourceValue: normalized.rvalue,
	}

	s.mu.RLock()
	_, ok = s.rules[tuple]
	s.mu.RUnlock()
	return ok
}

func (s *Store) List() []SilenceRule {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.sortedRulesLocked()
}

func (s *Store) Remove(id string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	s.mu.Lock()
	tuple, ok := s.byID[id]
	if !ok {
		s.mu.Unlock()
		return errors.New("silence rule not found: " + id)
	}
	prev := s.rules[tuple]
	delete(s.rules, tuple)
	delete(s.byID, id)
	snapshot := s.sortedRulesLocked()
	s.mu.Unlock()

	if err := s.saveSnapshot(snapshot); err != nil {
		s.mu.Lock()
		s.rules[tuple] = prev
		s.byID[id] = tuple
		s.mu.Unlock()
		return err
	}
	return nil
}

func (s *Store) saveSnapshot(rules []SilenceRule) error {
	data, err := json.MarshalIndent(rules, "", "  ")
	if err != nil {
		return err
	}
	return userctx.WriteFileOwnedAtomic(s.path, data, 0600, ".event-silences-*.tmp")
}

func (s *Store) sortedRulesLocked() []SilenceRule {
	rules := make([]SilenceRule, 0, len(s.rules))
	for _, rule := range s.rules {
		rules = append(rules, rule)
	}
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].Executable != rules[j].Executable {
			return rules[i].Executable < rules[j].Executable
		}
		if rules[i].ResourceType != rules[j].ResourceType {
			return rules[i].ResourceType < rules[j].ResourceType
		}
		if rules[i].ResourceValue != rules[j].ResourceValue {
			return rules[i].ResourceValue < rules[j].ResourceValue
		}
		return rules[i].ID < rules[j].ID
	})
	return rules
}

type normalizedRes struct {
	rtype  string
	rvalue string
}

func normalizeResource(resourceType, resourceValue string) (normalizedRes, bool) {
	switch resourceType {
	case "file":
		if resourceValue == "" {
			return normalizedRes{}, false
		}
		return normalizedRes{rtype: resourceType, rvalue: resourceValue}, true
	case "network":
		normalized, ok := normalizeNetworkResource(resourceValue)
		if !ok {
			return normalizedRes{}, false
		}
		return normalizedRes{rtype: resourceType, rvalue: normalized}, true
	default:
		return normalizedRes{}, false
	}
}

func ruleKey(executable, resourceType, resourceValue string) string {
	encoded, _ := json.Marshal([3]string{executable, resourceType, resourceValue})
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func normalizeNetworkResource(value string) (string, bool) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(value))
	if err != nil {
		return "", false
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return "", false
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return "", false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		host = addr.Unmap().String()
	} else {
		host = strings.TrimSuffix(strings.ToLower(host), ".")
		if host == "" {
			return "", false
		}
	}
	return net.JoinHostPort(host, strconv.FormatUint(port, 10)), true
}
