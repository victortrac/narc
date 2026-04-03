package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/victortrac/narc/internal/events"
	"github.com/victortrac/narc/internal/procutil"
	"github.com/victortrac/narc/internal/review"
	"github.com/victortrac/narc/internal/taint"
	"github.com/victortrac/narc/internal/watchlist"
)

var (
	ErrInvalidPromptDecision = errors.New("invalid prompt decision")
	ErrPromptNotFound        = errors.New("prompt not found")
	ErrEventNotFound         = errors.New("event not found")
	ErrEventNotDenied        = errors.New("event is not denied")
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
	store             *watchlist.Store
	silenceStore      *review.Store
	processor         *events.Processor
	configDir         string
	onRuleApply       RuleAppliedFunc
	onWatchlistUpdate WatchlistUpdatedFunc
	onTaintSnapshot   TaintSnapshotFunc
	onEventUpdated    EventUpdatedFunc
	enforcementPaused EnforcementPausedFunc
	onEnforcement     EnforcementUpdateFunc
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

// AddWatchlistEntry handles POST /api/watchlist/{section}.
func (h *Handlers) AddWatchlistEntry(w http.ResponseWriter, r *http.Request, section string) {
	var entry watchlist.WatchlistEntry
	if err := json.NewDecoder(r.Body).Decode(&entry); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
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
	var rule watchlist.Rule
	if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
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

// UpdateRule handles PUT /api/watchlist/rules/{ruleID}.
func (h *Handlers) UpdateRule(w http.ResponseWriter, r *http.Request, ruleID string) {
	var rule watchlist.Rule
	if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}

	if err := h.store.UpdateRule(ruleID, rule); err != nil {
		http.Error(w, "failed to update rule: "+err.Error(), http.StatusNotFound)
		return
	}

	w.WriteHeader(http.StatusOK)
}

// ReorderRules handles PUT /api/watchlist/{section}/{entryID}/rules/reorder.
func (h *Handlers) ReorderRules(w http.ResponseWriter, r *http.Request, section, entryID string) {
	var body struct {
		RuleIDs []string `json:"rule_ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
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
	if err := h.store.RemoveRule(ruleID); err != nil {
		http.Error(w, "failed to remove rule: "+err.Error(), http.StatusNotFound)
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

// ListEvents handles GET /api/events and returns all logged events as a JSON array.
func (h *Handlers) ListEvents(w http.ResponseWriter, r *http.Request) {
	evts := h.processor.Events()
	if evts == nil {
		evts = []events.Event{}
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
	state := taint.State{
		LiveProcesses: make(map[uint32]taint.LiveProcess),
		DerivedFiles:  make(map[string]taint.DerivedFile),
	}
	if h.onTaintSnapshot != nil {
		state = h.onTaintSnapshot()
		if state.LiveProcesses == nil {
			state.LiveProcesses = make(map[uint32]taint.LiveProcess)
		}
		if state.DerivedFiles == nil {
			state.DerivedFiles = make(map[string]taint.DerivedFile)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(state)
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
	json.NewEncoder(w).Encode(struct {
		Watchlist         watchlist.Watchlist `json:"watchlist"`
		WatchlistText     string              `json:"watchlist_text"`
		EnforcementPaused bool                `json:"enforcement_paused"`
	}{
		Watchlist:         wl,
		WatchlistText:     watchlistText,
		EnforcementPaused: h.enforcementPaused != nil && h.enforcementPaused(),
	})
}

// UpdateSettings handles PUT /api/settings and persists the current watchlist.
func (h *Handlers) UpdateSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Watchlist         watchlist.Watchlist `json:"watchlist"`
		WatchlistText     string              `json:"watchlist_text"`
		EnforcementPaused *bool               `json:"enforcement_paused"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}

	previous := h.store.Get()
	modifiedWatchlist := false

	if strings.TrimSpace(body.WatchlistText) != "" {
		if err := h.store.SaveText(body.WatchlistText); err != nil {
			http.Error(w, "invalid watchlist YAML: "+err.Error(), http.StatusBadRequest)
			return
		}
		modifiedWatchlist = true
	} else if len(body.Watchlist.Files) > 0 || len(body.Watchlist.Network) > 0 || len(body.Watchlist.Executables) > 0 {
		if err := h.store.Save(body.Watchlist); err != nil {
			http.Error(w, "failed to save watchlist: "+err.Error(), http.StatusInternalServerError)
			return
		}
		modifiedWatchlist = true
	}

	next := h.store.Get()

	if modifiedWatchlist && h.onWatchlistUpdate != nil {
		if err := h.onWatchlistUpdate(next); err != nil {
			_ = h.store.Save(previous)
			_ = h.onWatchlistUpdate(previous)
			http.Error(w, "failed to reload watchlist: "+err.Error(), http.StatusInternalServerError)
			return
		}
	}
	if body.EnforcementPaused != nil && h.onEnforcement != nil {
		if err := h.onEnforcement(*body.EnforcementPaused); err != nil {
			if modifiedWatchlist {
				_ = h.store.Save(previous)
				_ = h.onWatchlistUpdate(previous)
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

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(struct {
		Watchlist         watchlist.Watchlist `json:"watchlist"`
		WatchlistText     string              `json:"watchlist_text"`
		EnforcementPaused bool                `json:"enforcement_paused"`
	}{
		Watchlist:         next,
		WatchlistText:     watchlistText,
		EnforcementPaused: h.enforcementPaused != nil && h.enforcementPaused(),
	})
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
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}

	if err := h.RespondToPromptDecision(promptID, body.Decision); err != nil {
		switch {
		case errors.Is(err, ErrInvalidPromptDecision):
			http.Error(w, "invalid decision: "+body.Decision, http.StatusBadRequest)
		case errors.Is(err, ErrPromptNotFound):
			http.Error(w, "prompt not found", http.StatusNotFound)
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

	prompt, ok := h.processor.GetPrompt(promptID)
	if !ok {
		return ErrPromptNotFound
	}
	if prompt.Responded {
		return nil
	}

	h.processor.RespondToPrompt(promptID, decision)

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

	// Only persist permanent decisions to the watchlist store.
	if !isOnce {
		entry, _, err := h.store.FindOrCreateEntry(section, path, destination)
		if err != nil {
			return err
		}
		if _, err := h.store.AddRule(section, entry.ID, rule); err != nil {
			return err
		}
		if err := h.reloadEffectiveWatchlistState(); err != nil {
			return err
		}
	}

	if h.onRuleApply != nil {
		h.onRuleApply(rule, prompt.Event)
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

func (h *Handlers) effectiveWatchlist() watchlist.Watchlist {
	return h.store.Get()
}

func (h *Handlers) reloadEffectiveWatchlistState() error {
	if h.onWatchlistUpdate == nil {
		return nil
	}
	return h.onWatchlistUpdate(h.effectiveWatchlist())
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
