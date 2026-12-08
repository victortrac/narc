package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/victortrac/narc/internal/events"
	"github.com/victortrac/narc/internal/procutil"
	"github.com/victortrac/narc/internal/review"
	"github.com/victortrac/narc/internal/taint"
	"github.com/victortrac/narc/internal/watchlist"
)

const (
	maxJSONBodyBytes     int64 = 64 << 10 // 64 KiB
	maxSettingsBodyBytes int64 = 1 << 20  // 1 MiB
)

var (
	ErrInvalidPromptDecision  = errors.New("invalid prompt decision")
	ErrPromptNotFound         = errors.New("prompt not found")
	ErrPromptAlreadyResponded = errors.New("prompt already responded")
	ErrEventNotFound          = errors.New("event not found")
	ErrEventNotDenied         = errors.New("event is not denied")
)

// RuleAppliedFunc is called when a prompt response should be applied to the BPF layer.
type RuleAppliedFunc func(r watchlist.Rule, e events.Event)

// WatchlistUpdatedFunc is called after settings updates so the daemon can
// apply the new watchlist snapshot immediately.
type WatchlistUpdatedFunc func(w watchlist.Watchlist) error

// TaintSnapshotFunc returns the current taint state for API consumers.
type TaintSnapshotFunc func() taint.State

// EventUpdatedFunc is called after an event review-state mutation.
type EventUpdatedFunc func(e events.Event)

// EnforcementPausedFunc returns the current enforcement pause state.
type EnforcementPausedFunc func() bool

// EnforcementUpdateFunc persists a new enforcement pause state.
type EnforcementUpdateFunc func(paused bool) error

// Handlers holds the dependencies for all REST endpoint handlers.
type Handlers struct {
	store                      *watchlist.Store
	silenceStore               *review.Store
	processor                  *events.Processor
	configDir                  string
	settingsMu                 sync.Mutex
	promptMu                   sync.Mutex
	onRuleApply                RuleAppliedFunc
	onWatchlistUpdate          WatchlistUpdatedFunc
	onTaintSnapshot            TaintSnapshotFunc
	onEventUpdated             EventUpdatedFunc
	enforcementPaused          EnforcementPausedFunc
	onEnforcement              EnforcementUpdateFunc
	onUntaintProcess           func(pid uint32) (bool, error)
	onRemoveDerivedFile        func(path string) (bool, error)
	onClearTaint               func() error
	suppressWatchlistBroadcast atomic.Bool
	settingsBroadcasts         atomic.Uint64
	broadcastSettings          func(settingsSnapshot)
}

// NewHandlers creates a new Handlers with the given dependencies.
func NewHandlers(store *watchlist.Store, silenceStore *review.Store, processor *events.Processor, configDir string, onRuleApply RuleAppliedFunc, onWatchlistUpdate WatchlistUpdatedFunc, onTaintSnapshot TaintSnapshotFunc, onEventUpdated EventUpdatedFunc, enforcementPaused EnforcementPausedFunc, onEnforcement EnforcementUpdateFunc) *Handlers {
	return &Handlers{
		store:             store,
		silenceStore:      silenceStore,
		processor:         processor,
		configDir:         configDir,
		onRuleApply:       onRuleApply,
		onWatchlistUpdate: onWatchlistUpdate,
		onTaintSnapshot:   onTaintSnapshot,
		onEventUpdated:    onEventUpdated,
		enforcementPaused: enforcementPaused,
		onEnforcement:     onEnforcement,
	}
}

// SetTaintActions configures callbacks for live taint management endpoints.
func (h *Handlers) SetTaintActions(untaintProcess func(pid uint32) (bool, error), removeDerivedFile func(path string) (bool, error), clearTaint func() error) {
	if h == nil {
		return
	}
	h.onUntaintProcess = untaintProcess
	h.onRemoveDerivedFile = removeDerivedFile
	h.onClearTaint = clearTaint
}

func readLimitedBody(w http.ResponseWriter, r *http.Request, maxBytes int64) ([]byte, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return nil, false
		}
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return nil, false
	}
	return data, true
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) bool {
	data, ok := readLimitedBody(w, r, maxBytes)
	if !ok {
		return false
	}
	if err := json.Unmarshal(data, dst); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return false
	}
	return true
}

func isValidWatchlistID(id string) bool {
	if id == "" {
		return false
	}
	for _, r := range id {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
		switch r {
		case '/', '"', '\'', '\\':
			return false
		}
	}
	return true
}

func validateRuleForSection(section string, rule watchlist.Rule) error {
	if rule.ID != "" && !isValidWatchlistID(rule.ID) {
		return errors.New("invalid rule id")
	}
	if rule.Decision != "allow" && rule.Decision != "deny" {
		return fmt.Errorf("invalid decision %q: must be allow or deny", rule.Decision)
	}
	switch section {
	case "executables":
		if rule.Type != "file" && rule.Type != "network" {
			return fmt.Errorf("invalid rule type %q: must be file or network", rule.Type)
		}
	case "files":
		if rule.Type != "" && rule.Type != "file" {
			return fmt.Errorf("invalid rule type %q for files section", rule.Type)
		}
	case "network":
		if rule.Type != "" && rule.Type != "network" {
			return fmt.Errorf("invalid rule type %q for network section", rule.Type)
		}
	default:
		return fmt.Errorf("invalid section %q", section)
	}
	if rule.NoTaint {
		if rule.Decision != "allow" {
			return errors.New("no_taint is only valid on allow rules")
		}
		if section == "network" || rule.Type == "network" {
			return errors.New("no_taint is only valid on file rules")
		}
	}
	return nil
}

func findRuleWithSection(wl watchlist.Watchlist, ruleID string) (string, watchlist.Rule, bool) {
	for _, e := range wl.Files {
		for _, r := range e.Rules {
			if r.ID == ruleID {
				return "files", r, true
			}
		}
	}
	for _, e := range wl.Network {
		for _, r := range e.Rules {
			if r.ID == ruleID {
				return "network", r, true
			}
		}
	}
	for _, e := range wl.Executables {
		for _, r := range e.Rules {
			if r.ID == ruleID {
				return "executables", r, true
			}
		}
	}
	return "", watchlist.Rule{}, false
}

// AddWatchlistEntry handles POST /api/watchlist/{section}.
func (h *Handlers) AddWatchlistEntry(w http.ResponseWriter, r *http.Request, section string) {
	var entry watchlist.WatchlistEntry
	if !decodeJSONBody(w, r, maxJSONBodyBytes, &entry) {
		return
	}

	if entry.ID != "" && !isValidWatchlistID(entry.ID) {
		http.Error(w, "invalid entry id", http.StatusBadRequest)
		return
	}
	switch section {
	case "files", "executables":
		if strings.TrimSpace(entry.Path) == "" {
			http.Error(w, "path is required", http.StatusBadRequest)
			return
		}
	case "network":
		if strings.TrimSpace(entry.Destination) == "" {
			http.Error(w, "destination is required", http.StatusBadRequest)
			return
		}
	default:
		http.Error(w, "invalid section: must be files, network, or executables", http.StatusBadRequest)
		return
	}
	for _, rule := range entry.Rules {
		if err := validateRuleForSection(section, rule); err != nil {
			http.Error(w, "invalid rule: "+err.Error(), http.StatusBadRequest)
			return
		}
	}

	created, err := h.store.AddEntry(section, entry)
	if err != nil {
		http.Error(w, "failed to add entry: "+err.Error(), http.StatusBadRequest)
		return
	}

	if err := h.reloadEffectiveWatchlistState(); err != nil {
		http.Error(w, "failed to refresh watchlist: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(created)
}

// RemoveWatchlistEntry handles DELETE /api/watchlist/{section}/{entryID}.
func (h *Handlers) RemoveWatchlistEntry(w http.ResponseWriter, r *http.Request, section, entryID string) {
	if !isValidWatchlistID(entryID) {
		http.Error(w, "invalid entry id", http.StatusBadRequest)
		return
	}

	if err := h.store.RemoveEntry(section, entryID); err != nil {
		http.Error(w, "failed to remove entry: "+err.Error(), http.StatusNotFound)
		return
	}

	if err := h.reloadEffectiveWatchlistState(); err != nil {
		http.Error(w, "failed to refresh watchlist: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusOK)
}

// AddRule handles POST /api/watchlist/{section}/{entryID}/rules.
func (h *Handlers) AddRule(w http.ResponseWriter, r *http.Request, section, entryID string) {
	if !isValidWatchlistID(entryID) {
		http.Error(w, "invalid entry id", http.StatusBadRequest)
		return
	}

	var rule watchlist.Rule
	if !decodeJSONBody(w, r, maxJSONBodyBytes, &rule) {
		return
	}
	if err := validateRuleForSection(section, rule); err != nil {
		http.Error(w, "invalid rule: "+err.Error(), http.StatusBadRequest)
		return
	}

	created, err := h.store.AddRule(section, entryID, rule)
	if err != nil {
		http.Error(w, "failed to add rule: "+err.Error(), http.StatusBadRequest)
		return
	}

	if err := h.reloadEffectiveWatchlistState(); err != nil {
		http.Error(w, "failed to refresh watchlist: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(created)
}

type optionalTime struct {
	set   bool
	value *time.Time
}

func (o *optionalTime) UnmarshalJSON(data []byte) error {
	o.set = true
	if string(bytes.TrimSpace(data)) == "null" {
		o.value = nil
		return nil
	}
	var t time.Time
	if err := json.Unmarshal(data, &t); err != nil {
		return err
	}
	o.value = &t
	return nil
}

type updateRuleRequest struct {
	ID         string       `json:"id,omitempty"`
	Executable string       `json:"executable,omitempty"`
	Resource   string       `json:"resource,omitempty"`
	Type       string       `json:"type,omitempty"`
	Decision   string       `json:"decision"`
	NoTaint    bool         `json:"no_taint,omitempty"`
	Order      *int         `json:"order,omitempty"`
	Enabled    *bool        `json:"enabled,omitempty"`
	Expires    optionalTime `json:"expires,omitempty"`
}

// UpdateRule handles PUT /api/watchlist/rules/{ruleID}.
func (h *Handlers) UpdateRule(w http.ResponseWriter, r *http.Request, ruleID string) {
	if !isValidWatchlistID(ruleID) {
		http.Error(w, "invalid rule id", http.StatusBadRequest)
		return
	}

	var req updateRuleRequest
	if !decodeJSONBody(w, r, maxJSONBodyBytes, &req) {
		return
	}

	section, existing, found := findRuleWithSection(h.store.Get(), ruleID)
	if !found {
		http.Error(w, "failed to update rule: rule "+ruleID+" not found", http.StatusNotFound)
		return
	}

	rule := watchlist.Rule{
		ID:         req.ID,
		Executable: req.Executable,
		Resource:   req.Resource,
		Type:       req.Type,
		Decision:   req.Decision,
		NoTaint:    req.NoTaint,
		Order:      existing.Order,
		Enabled:    req.Enabled,
		Expires:    existing.Expires,
	}
	if req.Order != nil {
		rule.Order = *req.Order
	}
	if req.Expires.set {
		rule.Expires = req.Expires.value
	}

	if err := validateRuleForSection(section, rule); err != nil {
		http.Error(w, "invalid rule: "+err.Error(), http.StatusBadRequest)
		return
	}

	if err := h.store.UpdateRule(ruleID, rule); err != nil {
		http.Error(w, "failed to update rule: "+err.Error(), http.StatusNotFound)
		return
	}

	if err := h.reloadEffectiveWatchlistState(); err != nil {
		http.Error(w, "failed to refresh watchlist: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusOK)
}

// ReorderRules handles PUT /api/watchlist/{section}/{entryID}/rules/reorder.
func (h *Handlers) ReorderRules(w http.ResponseWriter, r *http.Request, section, entryID string) {
	if !isValidWatchlistID(entryID) {
		http.Error(w, "invalid entry id", http.StatusBadRequest)
		return
	}

	var body struct {
		RuleIDs []string `json:"rule_ids"`
	}
	if !decodeJSONBody(w, r, maxJSONBodyBytes, &body) {
		return
	}
	for _, id := range body.RuleIDs {
		if !isValidWatchlistID(id) {
			http.Error(w, "invalid rule id", http.StatusBadRequest)
			return
		}
	}

	if err := h.store.ReorderRules(section, entryID, body.RuleIDs); err != nil {
		http.Error(w, "failed to reorder rules: "+err.Error(), http.StatusBadRequest)
		return
	}

	if err := h.reloadEffectiveWatchlistState(); err != nil {
		http.Error(w, "failed to refresh watchlist: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusOK)
}

// RemoveRule handles DELETE /api/watchlist/rules/{ruleID}.
func (h *Handlers) RemoveRule(w http.ResponseWriter, r *http.Request, ruleID string) {
	if !isValidWatchlistID(ruleID) {
		http.Error(w, "invalid rule id", http.StatusBadRequest)
		return
	}

	if err := h.store.RemoveRule(ruleID); err != nil {
		http.Error(w, "failed to remove rule: "+err.Error(), http.StatusNotFound)
		return
	}

	if err := h.reloadEffectiveWatchlistState(); err != nil {
		http.Error(w, "failed to refresh watchlist: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusOK)
}

func (h *Handlers) ListMutedAlerts(w http.ResponseWriter, r *http.Request) {
	rules := []review.SilenceRule{}
	if h.silenceStore != nil {
		rules = h.silenceStore.List()
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(rules)
}

func (h *Handlers) DeleteMutedAlert(w http.ResponseWriter, r *http.Request) {
	if h.silenceStore == nil {
		http.Error(w, "silence store unavailable", http.StatusInternalServerError)
		return
	}

	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		http.Error(w, "missing id parameter", http.StatusBadRequest)
		return
	}

	if err := h.silenceStore.Remove(id); err != nil {
		http.Error(w, "failed to remove muted alert: "+err.Error(), http.StatusNotFound)
		return
	}

	w.WriteHeader(http.StatusOK)
}

// ListEvents handles GET /api/events and returns logged events as a JSON array.
// Supports an optional ?limit=N query parameter to return only the N most recent events.
func (h *Handlers) ListEvents(w http.ResponseWriter, r *http.Request) {
	limit := -1
	if limitStr := strings.TrimSpace(r.URL.Query().Get("limit")); limitStr != "" {
		parsed, err := strconv.Atoi(limitStr)
		if err != nil || parsed < 0 {
			http.Error(w, "invalid limit parameter", http.StatusBadRequest)
			return
		}
		limit = parsed
	}

	var evts []events.Event
	if limit == 0 {
		evts = []events.Event{}
	} else {
		evts = h.processor.Events()
		if limit > 0 && len(evts) > limit {
			evts = evts[len(evts)-limit:]
		}
		if evts == nil {
			evts = []events.Event{}
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(evts)
}

// ApproveEvent handles POST /api/events/{id}/approve by allowing future matching requests.
func (h *Handlers) ApproveEvent(w http.ResponseWriter, r *http.Request) {
	if err := h.AllowDeniedEvent(reviewEventIDFromPath(r.URL.Path)); err != nil {
		switch {
		case errors.Is(err, ErrEventNotFound):
			http.Error(w, "event not found", http.StatusNotFound)
		case errors.Is(err, ErrEventNotDenied):
			http.Error(w, "event is not denied", http.StatusBadRequest)
		default:
			http.Error(w, "failed to allow future requests: "+err.Error(), http.StatusInternalServerError)
		}
		return
	}
	w.WriteHeader(http.StatusOK)
}

// BlockEvent handles POST /api/events/{id}/block by creating a permanent deny rule.
func (h *Handlers) BlockEvent(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if len(parts) < 4 {
		http.Error(w, "invalid path", http.StatusBadRequest)
		return
	}
	eventID := parts[2]

	event, err := h.eventForAction(eventID)
	if err != nil {
		http.Error(w, "event not found", http.StatusNotFound)
		return
	}

	section, path, destination := resourceInfoForEvent(event)
	entry, _, err := h.store.FindOrCreateEntry(section, path, destination)
	if err != nil {
		http.Error(w, "failed to find or create entry: "+err.Error(), http.StatusInternalServerError)
		return
	}

	rule := watchlist.Rule{
		Executable: executableForEvent(event),
		Decision:   "deny",
	}
	created, err := h.store.AddRule(section, entry.ID, rule)
	if err != nil {
		http.Error(w, "failed to add rule: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if err := h.reloadEffectiveWatchlistState(); err != nil {
		http.Error(w, "failed to refresh watchlist: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if h.onRuleApply != nil {
		h.onRuleApply(created, event)
	}
	if err := h.markEventReviewedIfNeeded(event, "deny_future"); err != nil {
		http.Error(w, "failed to update event review state: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(created)
}

// AcknowledgeEvent handles POST /api/events/{id}/ack.
func (h *Handlers) AcknowledgeEvent(w http.ResponseWriter, r *http.Request) {
	if err := h.AcknowledgeDeniedEvent(reviewEventIDFromPath(r.URL.Path)); err != nil {
		switch {
		case errors.Is(err, ErrEventNotFound):
			http.Error(w, "event not found", http.StatusNotFound)
		case errors.Is(err, ErrEventNotDenied):
			http.Error(w, "event is not denied", http.StatusBadRequest)
		default:
			http.Error(w, "failed to acknowledge event: "+err.Error(), http.StatusInternalServerError)
		}
		return
	}
	w.WriteHeader(http.StatusOK)
}

// SilenceEvent handles POST /api/events/{id}/silence.
func (h *Handlers) SilenceEvent(w http.ResponseWriter, r *http.Request) {
	if err := h.SilenceDeniedEvent(reviewEventIDFromPath(r.URL.Path)); err != nil {
		switch {
		case errors.Is(err, ErrEventNotFound):
			http.Error(w, "event not found", http.StatusNotFound)
		case errors.Is(err, ErrEventNotDenied):
			http.Error(w, "event is not denied", http.StatusBadRequest)
		default:
			http.Error(w, "failed to silence event: "+err.Error(), http.StatusInternalServerError)
		}
		return
	}
	w.WriteHeader(http.StatusOK)
}

// ListTaint handles GET /api/taint and returns the current taint state.
func (h *Handlers) ListTaint(w http.ResponseWriter, r *http.Request) {
	var state taint.State
	if h.onTaintSnapshot != nil {
		state = h.onTaintSnapshot()
	}
	if state.LiveProcesses == nil {
		state.LiveProcesses = make(map[uint32]taint.LiveProcess)
	}
	if state.DerivedFiles == nil {
		state.DerivedFiles = make(map[string]taint.DerivedFile)
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(state)
}

// UntaintProcess handles DELETE /api/taint/processes/{pid}.
func (h *Handlers) UntaintProcess(w http.ResponseWriter, r *http.Request) {
	pidStr := strings.TrimPrefix(r.URL.Path, "/api/taint/processes/")
	if pidStr == "" || strings.Contains(pidStr, "/") {
		http.Error(w, "invalid pid", http.StatusBadRequest)
		return
	}
	parsed, err := strconv.ParseUint(pidStr, 10, 32)
	if err != nil || parsed == 0 {
		http.Error(w, "invalid pid", http.StatusBadRequest)
		return
	}
	if h.onUntaintProcess == nil {
		http.Error(w, "taint actions unavailable", http.StatusInternalServerError)
		return
	}
	removed, err := h.onUntaintProcess(uint32(parsed))
	if err != nil {
		http.Error(w, "failed to untaint process: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if !removed {
		http.Error(w, "tainted process not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// RemoveDerivedFile handles DELETE /api/taint/files?path=...
func (h *Handlers) RemoveDerivedFile(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSpace(r.URL.Query().Get("path"))
	if path == "" {
		http.Error(w, "missing path parameter", http.StatusBadRequest)
		return
	}
	if h.onRemoveDerivedFile == nil {
		http.Error(w, "taint actions unavailable", http.StatusInternalServerError)
		return
	}
	removed, err := h.onRemoveDerivedFile(path)
	if err != nil {
		http.Error(w, "failed to remove derived file: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if !removed {
		http.Error(w, "derived file not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// ClearTaint handles POST /api/taint/clear.
func (h *Handlers) ClearTaint(w http.ResponseWriter, r *http.Request) {
	if h.onClearTaint == nil {
		http.Error(w, "taint actions unavailable", http.StatusInternalServerError)
		return
	}
	if err := h.onClearTaint(); err != nil {
		http.Error(w, "failed to clear taint state: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// TrustEvent handles POST /api/events/{id}/trust.
func (h *Handlers) TrustEvent(w http.ResponseWriter, r *http.Request) {
	eventID := reviewEventIDFromPath(r.URL.Path)
	event, err := h.eventForAction(eventID)
	if err != nil {
		http.Error(w, "event not found", http.StatusNotFound)
		return
	}
	if event.Type == events.NetworkConnect || event.DestinationIP != "" || strings.TrimSpace(event.FilePath) == "" {
		http.Error(w, "trust action only applies to file events", http.StatusBadRequest)
		return
	}

	section, path, _ := resourceInfoForEvent(event)
	entry, _, err := h.store.FindOrCreateEntry(section, path, "")
	if err != nil {
		http.Error(w, "failed to find or create entry: "+err.Error(), http.StatusInternalServerError)
		return
	}

	rule := watchlist.Rule{
		Executable: executableForEvent(event),
		Decision:   "allow",
		NoTaint:    true,
	}
	created, err := h.store.AddRule(section, entry.ID, rule)
	if err != nil {
		http.Error(w, "failed to add rule: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if err := h.reloadEffectiveWatchlistState(); err != nil {
		http.Error(w, "failed to refresh watchlist: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if h.onRuleApply != nil {
		h.onRuleApply(created, event)
	}
	if h.onUntaintProcess != nil && event.PID != 0 {
		_, _ = h.onUntaintProcess(event.PID)
	}
	if updated, ok := h.processor.ReviewEvent(event.ID, "allow_trust", time.Now()); ok && h.onEventUpdated != nil {
		h.onEventUpdated(updated)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(created)
}

// ListPrompts handles GET /api/prompts and returns all pending prompts as a JSON array.
func (h *Handlers) ListPrompts(w http.ResponseWriter, r *http.Request) {
	prompts := h.processor.PendingPrompts()
	if prompts == nil {
		prompts = []events.Prompt{}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(prompts)
}

// ListSettings handles GET /api/settings and returns the current watchlist.
func (h *Handlers) ListSettings(w http.ResponseWriter, r *http.Request) {
	wl := h.store.Get()
	watchlistText, err := h.store.GetText()
	if err != nil {
		http.Error(w, "failed to load watchlist text: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(settingsSnapshot{
		Watchlist:         wl,
		WatchlistText:     watchlistText,
		EnforcementPaused: h.enforcementPaused != nil && h.enforcementPaused(),
	})
}

// UpdateSettings handles PUT /api/settings and persists the current watchlist.
func (h *Handlers) UpdateSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Watchlist         *watchlist.Watchlist `json:"watchlist"`
		WatchlistText     *string              `json:"watchlist_text"`
		EnforcementPaused *bool                `json:"enforcement_paused"`
	}
	if !decodeJSONBody(w, r, maxSettingsBodyBytes, &body) {
		return
	}

	h.settingsMu.Lock()
	defer h.settingsMu.Unlock()

	var previous watchlist.Watchlist
	modifiedWatchlist := body.WatchlistText != nil || body.Watchlist != nil
	if modifiedWatchlist {
		previous = h.store.Get()
		if body.WatchlistText != nil {
			if err := h.store.SaveText(*body.WatchlistText); err != nil {
				http.Error(w, "invalid watchlist YAML: "+err.Error(), http.StatusBadRequest)
				return
			}
		} else {
			if err := h.store.Save(*body.Watchlist); err != nil {
				http.Error(w, "failed to save watchlist: "+err.Error(), http.StatusInternalServerError)
				return
			}
		}
	}

	next := h.store.Get()
	updatingEnforcement := body.EnforcementPaused != nil && h.onEnforcement != nil
	deferBroadcast := modifiedWatchlist && updatingEnforcement

	if modifiedWatchlist && h.onWatchlistUpdate != nil {
		if deferBroadcast {
			h.suppressWatchlistBroadcast.Store(true)
		}
		err := h.onWatchlistUpdate(next)
		if err != nil {
			_ = h.store.Save(previous)
			_ = h.onWatchlistUpdate(previous)
			if deferBroadcast {
				h.suppressWatchlistBroadcast.Store(false)
			}
			http.Error(w, "failed to reload watchlist: "+err.Error(), http.StatusInternalServerError)
			return
		}
		if deferBroadcast {
			h.suppressWatchlistBroadcast.Store(false)
		}
	}

	beforeBroadcasts := h.settingsBroadcasts.Load()
	if updatingEnforcement {
		if err := h.onEnforcement(*body.EnforcementPaused); err != nil {
			if modifiedWatchlist {
				_ = h.store.Save(previous)
				if h.onWatchlistUpdate != nil {
					h.suppressWatchlistBroadcast.Store(true)
					_ = h.onWatchlistUpdate(previous)
					h.suppressWatchlistBroadcast.Store(false)
				}
			}
			http.Error(w, "failed to update enforcement state: "+err.Error(), http.StatusInternalServerError)
			return
		}
	}

	watchlistText, err := h.store.GetText()
	if err != nil {
		http.Error(w, "failed to reload watchlist text: "+err.Error(), http.StatusInternalServerError)
		return
	}

	snapshot := settingsSnapshot{
		Watchlist:         next,
		WatchlistText:     watchlistText,
		EnforcementPaused: h.enforcementPaused != nil && h.enforcementPaused(),
	}
	if deferBroadcast && h.settingsBroadcasts.Load() == beforeBroadcasts && h.broadcastSettings != nil {
		h.broadcastSettings(snapshot)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(snapshot)
}

// RespondToPrompt handles POST /api/prompts/{id}/respond.
func (h *Handlers) RespondToPrompt(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if len(parts) < 4 {
		http.Error(w, "invalid path", http.StatusBadRequest)
		return
	}
	promptID := parts[2]

	var body struct {
		Decision string `json:"decision"`
	}
	if !decodeJSONBody(w, r, maxJSONBodyBytes, &body) {
		return
	}

	if err := h.RespondToPromptDecision(promptID, body.Decision); err != nil {
		switch {
		case errors.Is(err, ErrInvalidPromptDecision):
			http.Error(w, "invalid decision: "+body.Decision, http.StatusBadRequest)
		case errors.Is(err, ErrPromptNotFound):
			http.Error(w, "prompt not found", http.StatusNotFound)
		case errors.Is(err, ErrPromptAlreadyResponded):
			http.Error(w, "prompt already responded", http.StatusConflict)
		default:
			http.Error(w, "failed to respond to prompt: "+err.Error(), http.StatusInternalServerError)
		}
		return
	}

	w.WriteHeader(http.StatusOK)
}

// RespondToPromptDecision applies a prompt decision using the same code path for
// HTTP and in-process callers such as desktop notifications.
func (h *Handlers) RespondToPromptDecision(promptID, decision string) error {
	var ruleDecision string
	switch decision {
	case "allow":
		ruleDecision = "allow"
	case "deny", "deny_once":
		ruleDecision = "deny"
	default:
		return ErrInvalidPromptDecision
	}

	h.promptMu.Lock()
	defer h.promptMu.Unlock()

	prompt, ok := h.processor.GetPrompt(promptID)
	if !ok {
		return ErrPromptNotFound
	}
	if prompt.Responded {
		return ErrPromptAlreadyResponded
	}

	section, path, destination := resourceInfoForEvent(prompt.Event)
	rule := watchlist.Rule{
		Executable: executableForEvent(prompt.Event),
		Decision:   ruleDecision,
	}

	isOnce := decision == "deny_once"

	if isOnce {
		expiry := time.Now().Add(24 * time.Hour)
		rule.Expires = &expiry
	}

	// Only persist permanent decisions to the watchlist store, and persist/reload
	// BEFORE consuming the prompt so transient errors remain retryable.
	if !isOnce {
		previous := h.store.Get()
		entry, _, err := h.store.FindOrCreateEntry(section, path, destination)
		if err != nil {
			return err
		}
		created, err := h.store.AddRule(section, entry.ID, rule)
		if err != nil {
			_ = h.store.Save(previous)
			return err
		}
		if err := h.reloadEffectiveWatchlistState(); err != nil {
			_ = h.store.Save(previous)
			_ = h.reloadEffectiveWatchlistState()
			return err
		}
		rule = created
	}

	h.processor.RespondToPrompt(promptID, decision)

	if h.onRuleApply != nil {
		h.onRuleApply(rule, prompt.Event)
	}
	if updated, ok := h.processor.GetEvent(prompt.Event.ID); ok && h.onEventUpdated != nil {
		h.onEventUpdated(updated)
	}

	return nil
}

func executableForEvent(e events.Event) string {
	if e.Executable != "" {
		return e.Executable
	}
	return procutil.ResolveExecutable(e.PID, e.Comm)
}

func resourceInfoForEvent(e events.Event) (section, path, destination string) {
	if e.Type == events.NetworkConnect || e.DestinationIP != "" {
		host := e.DestinationHost
		if host == "" {
			host = e.DestinationIP
		}
		return "network", "", watchlist.FormatNetworkResource(host, e.DestinationPort)
	}
	return "files", e.FilePath, ""
}

func (h *Handlers) reloadEffectiveWatchlistState() error {
	if h.onWatchlistUpdate == nil {
		return nil
	}
	return h.onWatchlistUpdate(h.store.Get())
}

func reviewEventIDFromPath(path string) string {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) < 4 {
		return ""
	}
	return parts[2]
}

func (h *Handlers) eventForReviewAction(eventID string) (events.Event, error) {
	if strings.TrimSpace(eventID) == "" {
		return events.Event{}, ErrEventNotFound
	}
	event, err := h.eventForAction(eventID)
	if err != nil {
		return events.Event{}, err
	}
	if !strings.EqualFold(event.Decision, "denied") {
		return events.Event{}, ErrEventNotDenied
	}
	return event, nil
}

func (h *Handlers) eventForAction(eventID string) (events.Event, error) {
	if strings.TrimSpace(eventID) == "" {
		return events.Event{}, ErrEventNotFound
	}
	event, ok := h.processor.GetEvent(eventID)
	if !ok {
		return events.Event{}, ErrEventNotFound
	}
	return event, nil
}

func (h *Handlers) markDeniedEventReviewed(eventID, action string, reviewedAt time.Time) (events.Event, error) {
	updated, ok := h.processor.ReviewEvent(eventID, action, reviewedAt)
	if !ok {
		return events.Event{}, ErrEventNotFound
	}
	if h.onEventUpdated != nil {
		h.onEventUpdated(updated)
	}
	return updated, nil
}

func (h *Handlers) AcknowledgeDeniedEvent(eventID string) error {
	if _, err := h.eventForReviewAction(eventID); err != nil {
		return err
	}
	_, err := h.markDeniedEventReviewed(eventID, "ack", time.Now())
	return err
}

func (h *Handlers) SilenceDeniedEvent(eventID string) error {
	event, err := h.eventForAction(eventID)
	if err != nil {
		return err
	}
	if h.silenceStore == nil {
		return errors.New("silence store unavailable")
	}
	section, path, destination := resourceInfoForEvent(event)
	var resourceType, resourceValue string
	if section == "files" {
		resourceType = "file"
		resourceValue = path
	} else {
		resourceType = "network"
		resourceValue = destination
	}
	if _, err := h.silenceStore.AddExact(executableForEvent(event), resourceType, resourceValue); err != nil {
		return err
	}
	return h.markEventReviewedIfNeeded(event, "ack_silence")
}

func (h *Handlers) AllowDeniedEvent(eventID string) error {
	event, err := h.eventForAction(eventID)
	if err != nil {
		return err
	}

	section, path, destination := resourceInfoForEvent(event)
	entry, _, err := h.store.FindOrCreateEntry(section, path, destination)
	if err != nil {
		return err
	}

	rule := watchlist.Rule{
		Executable: executableForEvent(event),
		Decision:   "allow",
	}
	created, err := h.store.AddRule(section, entry.ID, rule)
	if err != nil {
		return err
	}
	if err := h.reloadEffectiveWatchlistState(); err != nil {
		return err
	}
	if h.onRuleApply != nil {
		h.onRuleApply(created, event)
	}
	return h.markEventReviewedIfNeeded(event, "allow_future")
}

func (h *Handlers) markEventReviewedIfNeeded(event events.Event, action string) error {
	if !strings.EqualFold(event.Decision, "denied") || !event.NeedsReview {
		return nil
	}
	_, err := h.markDeniedEventReviewed(event.ID, action, time.Now())
	return err
}
