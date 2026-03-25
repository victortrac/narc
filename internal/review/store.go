package review

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/victortrac/auditor/internal/userctx"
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
		if rule.ID == "" {
			rule.ID = ruleKey(rule.Executable, rule.ResourceType, rule.ResourceValue)
		}
		s.rules[rule.ID] = rule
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
	s.rules[rule.ID] = rule
	if err := s.saveLocked(); err != nil {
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

	if _, ok := s.rules[id]; !ok {
		return errors.New("silence rule not found: " + id)
	}
	delete(s.rules, id)
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	if err := userctx.EnsureDirOwned(filepathDir(s.path), 0755); err != nil {
		return err
	}

	rules := s.sortedRulesLocked()

	data, err := json.MarshalIndent(rules, "", "  ")
	if err != nil {
		return err
	}
	return userctx.WriteFileOwned(s.path, data, 0644)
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
	return executable + "|" + resourceType + "|" + resourceValue
}

func normalizeNetworkResource(value string) (string, bool) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(value))
	if err != nil {
		return "", false
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return "", false
	}
	if strings.TrimSpace(host) == "" {
		return "", false
	}
	return fmt.Sprintf("%s:%d", strings.TrimSuffix(strings.ToLower(host), "."), port), true
}

func filepathDir(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			if i == 0 {
				return "/"
			}
			return path[:i]
		}
	}
	return "."
}
