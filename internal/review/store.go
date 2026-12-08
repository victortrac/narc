package review

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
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

type Store struct {
	mu    sync.RWMutex
	rules map[string]SilenceRule
	path  string
}

func NewStore(path string) (*Store, error) {
	s := &Store{
		rules: make(map[string]SilenceRule),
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
		key := ruleKey(rule.Executable, rule.ResourceType, rule.ResourceValue)
		if rule.ID == "" {
			rule.ID = key
		}
		s.rules[key] = rule
	}
	return s, nil
}

func (s *Store) AddExact(executable, resourceType, resourceValue string) (SilenceRule, error) {
	normalized, ok := normalizeResource(resourceType, resourceValue)
	if !ok {
		return SilenceRule{}, errors.New("invalid resource")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	key := ruleKey(executable, normalized.rtype, normalized.rvalue)
	if existing, ok := s.rules[key]; ok {
		return existing, nil
	}

	rule := SilenceRule{
		ID:            key,
		Executable:    executable,
		ResourceType:  normalized.rtype,
		ResourceValue: normalized.rvalue,
		CreatedAt:     time.Now(),
	}
	s.rules[key] = rule
	if err := s.saveLocked(); err != nil {
		delete(s.rules, key)
		return SilenceRule{}, err
	}
	return rule, nil
}

func (s *Store) IsSilenced(executable, resourceType, resourceValue string) bool {
	normalized, ok := normalizeResource(resourceType, resourceValue)
	if !ok {
		return false
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok = s.rules[ruleKey(executable, normalized.rtype, normalized.rvalue)]
	return ok
}

func (s *Store) List() []SilenceRule {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.sortedRulesLocked()
}

func (s *Store) Remove(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	targetKey := ""
	var prev SilenceRule
	if r, ok := s.rules[id]; ok {
		targetKey = id
		prev = r
	} else {
		for k, r := range s.rules {
			if r.ID == id {
				targetKey = k
				prev = r
				break
			}
		}
	}
	if targetKey == "" {
		return errors.New("silence rule not found: " + id)
	}
	delete(s.rules, targetKey)
	if err := s.saveLocked(); err != nil {
		s.rules[targetKey] = prev
		return err
	}
	return nil
}

func (s *Store) saveLocked() error {
	if err := userctx.EnsureDirOwned(filepath.Dir(s.path), 0700); err != nil {
		return err
	}

	rules := s.sortedRulesLocked()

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
