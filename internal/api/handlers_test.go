package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/victortrac/narc/internal/events"
	"github.com/victortrac/narc/internal/review"
	"github.com/victortrac/narc/internal/taint"
	"github.com/victortrac/narc/internal/watchlist"
)

func newTestRequest(method, target string, body io.Reader) *http.Request {
	if strings.HasPrefix(target, "/") {
		target = "http://127.0.0.1:8844" + target
	}
	return httptest.NewRequest(method, target, body)
}

func setupTestServer(t *testing.T) *Server {
	srv, _ := setupTestServerWithHooks(t, nil, nil, nil, nil, nil, nil)
	return srv
}

func setupTestServerWithHooks(t *testing.T, onRuleApply RuleAppliedFunc, onWatchlistUpdate WatchlistUpdatedFunc, onTaintSnapshot TaintSnapshotFunc, onEventUpdate EventUpdatedFunc, enforcementPaused EnforcementPausedFunc, onEnforcementUpdate EnforcementUpdateFunc) (*Server, string) {
	t.Helper()

	dir := t.TempDir()

	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("failed to create watchlist store: %v", err)
	}
	silenceStore, err := review.NewStore(fmt.Sprintf("%s/event-silences.json", dir))
	if err != nil {
		t.Fatalf("failed to create silence store: %v", err)
	}

	eventCh := make(chan events.Event, 100)
	processor := events.NewProcessor(eventCh, time.Minute, 10000)

	return NewServer(store, silenceStore, processor, "test-token", 0, dir, onRuleApply, onWatchlistUpdate, onTaintSnapshot, onEventUpdate, enforcementPaused, onEnforcementUpdate), dir
}

func authHeader() string {
	return "Bearer test-token"
}

// --- Watchlist entry and rule CRUD tests ---

func TestAddWatchlistEntry(t *testing.T) {
	srv := setupTestServer(t)
	handler := srv.Handler()

	entry := watchlist.WatchlistEntry{
		Path: "/etc/passwd",
	}
	bodyJSON, _ := json.Marshal(entry)

	req := newTestRequest(http.MethodPost, "/api/watchlist/files", bytes.NewReader(bodyJSON))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	var created watchlist.WatchlistEntry
	if err := json.NewDecoder(w.Body).Decode(&created); err != nil {
		t.Fatalf("decode created entry: %v", err)
	}
	if created.ID == "" {
		t.Error("expected entry to have an auto-generated ID")
	}
	if created.Path != "/etc/passwd" {
		t.Errorf("path = %q, want %q", created.Path, "/etc/passwd")
	}
}

func TestAddWatchlistNetworkEntry(t *testing.T) {
	srv := setupTestServer(t)
	handler := srv.Handler()

	entry := watchlist.WatchlistEntry{
		Destination: "github.com:443",
	}
	bodyJSON, _ := json.Marshal(entry)

	req := newTestRequest(http.MethodPost, "/api/watchlist/network", bytes.NewReader(bodyJSON))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	var created watchlist.WatchlistEntry
	if err := json.NewDecoder(w.Body).Decode(&created); err != nil {
		t.Fatalf("decode created entry: %v", err)
	}
	if created.Destination != "github.com:443" {
		t.Errorf("destination = %q, want %q", created.Destination, "github.com:443")
	}
}

func TestRemoveWatchlistEntry(t *testing.T) {
	srv := setupTestServer(t)
	handler := srv.Handler()

	// Add an entry first
	entry := watchlist.WatchlistEntry{Path: "/tmp/test"}
	bodyJSON, _ := json.Marshal(entry)
	req := newTestRequest(http.MethodPost, "/api/watchlist/files", bytes.NewReader(bodyJSON))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("create: expected 201, got %d: %s", w.Code, w.Body.String())
	}

	var created watchlist.WatchlistEntry
	json.NewDecoder(w.Body).Decode(&created)

	// Delete it
	req2 := newTestRequest(http.MethodDelete, "/api/watchlist/files/"+created.ID, nil)
	req2.Header.Set("Authorization", authHeader())
	w2 := httptest.NewRecorder()
	handler.ServeHTTP(w2, req2)

	if w2.Code != http.StatusOK {
		t.Fatalf("delete: expected 200, got %d: %s", w2.Code, w2.Body.String())
	}
}

func TestAddRuleToEntry(t *testing.T) {
	srv := setupTestServer(t)
	handler := srv.Handler()

	// Add an entry
	entry := watchlist.WatchlistEntry{Path: "/etc/passwd"}
	bodyJSON, _ := json.Marshal(entry)
	req := newTestRequest(http.MethodPost, "/api/watchlist/files", bytes.NewReader(bodyJSON))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	var created watchlist.WatchlistEntry
	json.NewDecoder(w.Body).Decode(&created)

	// Add a rule to the entry
	rule := watchlist.Rule{
		Executable: "/usr/bin/cat",
		Decision:   "allow",
	}
	ruleJSON, _ := json.Marshal(rule)
	req2 := newTestRequest(http.MethodPost, "/api/watchlist/files/"+created.ID+"/rules", bytes.NewReader(ruleJSON))
	req2.Header.Set("Authorization", authHeader())
	req2.Header.Set("Content-Type", "application/json")
	w2 := httptest.NewRecorder()
	handler.ServeHTTP(w2, req2)

	if w2.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w2.Code, w2.Body.String())
	}

	var createdRule watchlist.Rule
	if err := json.NewDecoder(w2.Body).Decode(&createdRule); err != nil {
		t.Fatalf("decode rule: %v", err)
	}
	if createdRule.ID == "" {
		t.Error("expected rule to have an auto-generated ID")
	}
	if createdRule.Decision != "allow" {
		t.Errorf("decision = %q, want %q", createdRule.Decision, "allow")
	}
}

func TestAddWatchlistEntryReloadsWatchlist(t *testing.T) {
	calls := 0
srv, _ := setupTestServerWithHooks(t, nil, func(wl watchlist.Watchlist) error {
		calls++
		return nil
}, nil, nil, nil, nil)
	handler := srv.Handler()

	entry := watchlist.WatchlistEntry{Path: "/etc/passwd"}
	bodyJSON, _ := json.Marshal(entry)
	req := newTestRequest(http.MethodPost, "/api/watchlist/files", bytes.NewReader(bodyJSON))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}
	if calls != 1 {
		t.Fatalf("watchlist callback calls = %d, want 1", calls)
	}
}

func TestUpdateRule(t *testing.T) {
	srv := setupTestServer(t)
	handler := srv.Handler()

	// Add entry + rule
	entry := watchlist.WatchlistEntry{Path: "/etc/passwd"}
	bodyJSON, _ := json.Marshal(entry)
	req := newTestRequest(http.MethodPost, "/api/watchlist/files", bytes.NewReader(bodyJSON))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	var created watchlist.WatchlistEntry
	json.NewDecoder(w.Body).Decode(&created)

	rule := watchlist.Rule{Executable: "/usr/bin/cat", Decision: "allow"}
	ruleJSON, _ := json.Marshal(rule)
	req2 := newTestRequest(http.MethodPost, "/api/watchlist/files/"+created.ID+"/rules", bytes.NewReader(ruleJSON))
	req2.Header.Set("Authorization", authHeader())
	req2.Header.Set("Content-Type", "application/json")
	w2 := httptest.NewRecorder()
	handler.ServeHTTP(w2, req2)

	var createdRule watchlist.Rule
	json.NewDecoder(w2.Body).Decode(&createdRule)

	// Update the rule
	updatedRule := watchlist.Rule{Executable: "/usr/bin/cat", Decision: "deny"}
	updatedJSON, _ := json.Marshal(updatedRule)
	req3 := newTestRequest(http.MethodPut, "/api/watchlist/rules/"+createdRule.ID, bytes.NewReader(updatedJSON))
	req3.Header.Set("Authorization", authHeader())
	req3.Header.Set("Content-Type", "application/json")
	w3 := httptest.NewRecorder()
	handler.ServeHTTP(w3, req3)

	if w3.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w3.Code, w3.Body.String())
	}
}

func TestRemoveRule(t *testing.T) {
	srv := setupTestServer(t)
	handler := srv.Handler()

	// Add entry + rule
	entry := watchlist.WatchlistEntry{Path: "/etc/passwd"}
	bodyJSON, _ := json.Marshal(entry)
	req := newTestRequest(http.MethodPost, "/api/watchlist/files", bytes.NewReader(bodyJSON))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	var created watchlist.WatchlistEntry
	json.NewDecoder(w.Body).Decode(&created)

	rule := watchlist.Rule{Executable: "/usr/bin/cat", Decision: "deny"}
	ruleJSON, _ := json.Marshal(rule)
	req2 := newTestRequest(http.MethodPost, "/api/watchlist/files/"+created.ID+"/rules", bytes.NewReader(ruleJSON))
	req2.Header.Set("Authorization", authHeader())
	req2.Header.Set("Content-Type", "application/json")
	w2 := httptest.NewRecorder()
	handler.ServeHTTP(w2, req2)

	var createdRule watchlist.Rule
	json.NewDecoder(w2.Body).Decode(&createdRule)

	// Remove the rule
	req3 := newTestRequest(http.MethodDelete, "/api/watchlist/rules/"+createdRule.ID, nil)
	req3.Header.Set("Authorization", authHeader())
	w3 := httptest.NewRecorder()
	handler.ServeHTTP(w3, req3)

	if w3.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w3.Code, w3.Body.String())
	}
}

// --- Event tests ---

func TestListEvents(t *testing.T) {
	srv := setupTestServer(t)
	handler := srv.Handler()

	req := newTestRequest(http.MethodGet, "/api/events", nil)
	req.Header.Set("Authorization", authHeader())
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var result []events.Event
	if err := json.NewDecoder(w.Body).Decode(&result); err != nil {
		t.Fatalf("failed to decode: %v", err)
	}

	if result == nil {
		t.Error("expected empty array, not null")
	}
}

func TestListEventsLimitQueryParam(t *testing.T) {
	srv := setupTestServer(t)
	for i := 1; i <= 5; i++ {
		srv.processor.RecordEvent(events.Event{
			ID:       fmt.Sprintf("evt-%d", i),
			Type:     events.FileAccess,
			FilePath: fmt.Sprintf("/tmp/file-%d", i),
			Decision: "allowed",
		})
	}
	handler := srv.Handler()

	t.Run("limit returns most recent N events in order", func(t *testing.T) {
		req := newTestRequest(http.MethodGet, "/api/events?limit=2", nil)
		req.Header.Set("Authorization", authHeader())
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", w.Code)
		}
		var evts []events.Event
		if err := json.Unmarshal(w.Body.Bytes(), &evts); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if len(evts) != 2 || evts[0].FilePath != "/tmp/file-4" || evts[1].FilePath != "/tmp/file-5" {
			t.Fatalf("got events %+v, want [/tmp/file-4, /tmp/file-5]", evts)
		}
	})

	t.Run("limit=0 returns empty array", func(t *testing.T) {
		req := newTestRequest(http.MethodGet, "/api/events?limit=0", nil)
		req.Header.Set("Authorization", authHeader())
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", w.Code)
		}
		var evts []events.Event
		if err := json.Unmarshal(w.Body.Bytes(), &evts); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if len(evts) != 0 {
			t.Fatalf("got %d events, want 0", len(evts))
		}
	})

	t.Run("invalid limit returns 400", func(t *testing.T) {
		for _, q := range []string{"-1", "abc"} {
			req := newTestRequest(http.MethodGet, "/api/events?limit="+q, nil)
			req.Header.Set("Authorization", authHeader())
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("limit=%s status = %d, want 400", q, w.Code)
			}
		}
	})
}

func TestListTaint(t *testing.T) {
	snapshot := func() taint.State {
		return taint.State{
			LiveProcesses: map[uint32]taint.LiveProcess{
				100: {
					PID:           100,
					UID:           0,
					Username:      "root",
					UserKind:      "root",
					Executable:    "/usr/bin/aws",
					ProviderTags:  []string{"aws"},
					TaintReason:   "read ~/.aws/credentials",
					FirstSeenAt:   time.Unix(1710000000, 0).UTC(),
					LastUpdatedAt: time.Unix(1710000001, 0).UTC(),
				},
			},
			DerivedFiles: map[string]taint.DerivedFile{
				"/tmp/export.txt": {
					Path:              "/tmp/export.txt",
					ProviderTags:      []string{"aws"},
					CreatedByPID:      100,
					CreatedByUID:      0,
					CreatedByUsername: "root",
					CreatedByUserKind: "root",
					CreatedAt:         time.Unix(1710000002, 0).UTC(),
					TaintReason:       "created by tainted pid 100",
				},
			},
		}
	}
srv, _ := setupTestServerWithHooks(t, nil, nil, snapshot, nil, nil, nil)
	handler := srv.Handler()

	req := newTestRequest(http.MethodGet, "/api/taint", nil)
	req.Header.Set("Authorization", authHeader())
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var result taint.State
	if err := json.NewDecoder(w.Body).Decode(&result); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(result.LiveProcesses) != 1 {
		t.Fatalf("expected 1 live process, got %d", len(result.LiveProcesses))
	}
	if len(result.DerivedFiles) != 1 {
		t.Fatalf("expected 1 derived file, got %d", len(result.DerivedFiles))
	}
	if got := result.LiveProcesses[100].Username; got != "root" {
		t.Fatalf("live process username = %q, want %q", got, "root")
	}
	if got := result.LiveProcesses[100].UserKind; got != "root" {
		t.Fatalf("live process user kind = %q, want %q", got, "root")
	}
	if got := result.DerivedFiles["/tmp/export.txt"].CreatedByUsername; got != "root" {
		t.Fatalf("derived file username = %q, want %q", got, "root")
	}
}

func TestListEventsIncludesUserIdentity(t *testing.T) {
	srv := setupTestServer(t)
	handler := srv.Handler()

	event := events.Event{
		Executable: "/usr/bin/curl",
		PID:        123,
		UID:        0,
		Username:   "root",
		UserKind:   "root",
		FilePath:   "/etc/shadow",
		Decision:   "allowed",
	}
	srv.processor.RecordEvent(event)

	req := newTestRequest(http.MethodGet, "/api/events", nil)
	req.Header.Set("Authorization", authHeader())
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var result []events.Event
	if err := json.NewDecoder(w.Body).Decode(&result); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if len(result) != 1 {
		t.Fatalf("expected 1 event, got %d", len(result))
	}
	if result[0].Username != "root" || result[0].UserKind != "root" {
		t.Fatalf("event actor = (%q,%q), want (%q,%q)", result[0].Username, result[0].UserKind, "root", "root")
	}
}

// --- Prompt tests ---

func TestRespondToPrompt(t *testing.T) {
	srv := setupTestServer(t)
	handler := srv.Handler()

	// Create an event/prompt via processor
	e := events.Event{
		Executable: "/usr/bin/vim",
		FilePath:   "/etc/hosts",
		Comm:       "vim",
		Decision:   "denied",
	}
	srv.processor.HandleEvent(e)

	// Get pending prompts
	req := newTestRequest(http.MethodGet, "/api/prompts", nil)
	req.Header.Set("Authorization", authHeader())
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("list prompts: expected 200, got %d", w.Code)
	}

	var prompts []events.Prompt
	if err := json.NewDecoder(w.Body).Decode(&prompts); err != nil {
		t.Fatalf("decode prompts: %v", err)
	}

	if len(prompts) == 0 {
		t.Fatal("expected at least 1 prompt")
	}

	promptID := prompts[0].ID

	// Respond to the prompt
	decision := map[string]string{"decision": "allow"}
	decisionJSON, _ := json.Marshal(decision)

	req2 := newTestRequest(http.MethodPost,
		"/api/prompts/"+promptID+"/respond",
		bytes.NewReader(decisionJSON))
	req2.Header.Set("Authorization", authHeader())
	req2.Header.Set("Content-Type", "application/json")
	w2 := httptest.NewRecorder()
	handler.ServeHTTP(w2, req2)

	if w2.Code != http.StatusOK {
		t.Fatalf("respond: expected 200, got %d: %s", w2.Code, w2.Body.String())
	}
}

func TestServerRespondToPromptDecisionIsIdempotent(t *testing.T) {
	var applyCalls int
srv, _ := setupTestServerWithHooks(t, func(r watchlist.Rule, e events.Event) {
		applyCalls++
}, nil, nil, nil, nil, nil)

	srv.processor.HandleEvent(events.Event{
		Executable: "/usr/bin/vim",
		FilePath:   "/etc/hosts",
		Comm:       "vim",
		Decision:   "denied",
	})

	prompts := srv.processor.PendingPrompts()
	if len(prompts) != 1 {
		t.Fatalf("pending prompts = %d, want 1", len(prompts))
	}

	if err := srv.RespondToPromptDecision(prompts[0].ID, "allow"); err != nil {
		t.Fatalf("first RespondToPromptDecision() error: %v", err)
	}
	if err := srv.RespondToPromptDecision(prompts[0].ID, "deny"); !errors.Is(err, ErrPromptAlreadyResponded) {
		t.Fatalf("second RespondToPromptDecision() error = %v, want ErrPromptAlreadyResponded", err)
	}

	// The first "allow" should have created a rule; the second call should be ignored
	// because the prompt is already marked responded.
	if applyCalls != 1 {
		t.Fatalf("apply callback calls = %d, want 1", applyCalls)
	}

	prompt, ok := srv.processor.GetPrompt(prompts[0].ID)
	if !ok {
		t.Fatal("expected prompt to remain readable after response")
	}
	if !prompt.Responded {
		t.Fatal("expected prompt to be marked responded")
	}
	if prompt.Event.Decision != "allow" {
		t.Fatalf("prompt decision = %q, want %q", prompt.Event.Decision, "allow")
	}
}

func TestUnauthorizedRequest(t *testing.T) {
	srv := setupTestServer(t)
	handler := srv.Handler()

	req := newTestRequest(http.MethodGet, "/api/events", nil)
	// No Authorization header
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestListPromptsEmpty(t *testing.T) {
	srv := setupTestServer(t)
	handler := srv.Handler()

	req := newTestRequest(http.MethodGet, "/api/prompts", nil)
	req.Header.Set("Authorization", authHeader())
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var result []events.Prompt
	if err := json.NewDecoder(w.Body).Decode(&result); err != nil {
		t.Fatalf("failed to decode: %v", err)
	}

	if result == nil {
		t.Error("expected empty array, not null")
	}
}

// --- Settings tests ---

func TestListSettings(t *testing.T) {
	srv, _ := setupTestServerWithHooks(t, nil, nil, nil, nil, func() bool { return true }, nil)
	handler := srv.Handler()

	req := newTestRequest(http.MethodGet, "/api/settings", nil)
	req.Header.Set("Authorization", authHeader())
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var result struct {
		Watchlist         watchlist.Watchlist `json:"watchlist"`
		WatchlistText     string              `json:"watchlist_text"`
		EnforcementPaused bool                `json:"enforcement_paused"`
	}
	if err := json.NewDecoder(w.Body).Decode(&result); err != nil {
		t.Fatalf("decode settings: %v", err)
	}

	// The default watchlist should have some files and network entries
	if len(result.Watchlist.Files) == 0 {
		t.Error("expected default watchlist to have file entries")
	}
	if result.WatchlistText == "" {
		t.Fatal("expected watchlist_text in settings response")
	}
	if !result.EnforcementPaused {
		t.Fatal("expected enforcement_paused in settings response")
	}
}

func TestUpdateSettingsPersistsWatchlistAndReloads(t *testing.T) {
	var applied watchlist.Watchlist
	var calls int

	srv, _ := setupTestServerWithHooks(t, nil, func(wl watchlist.Watchlist) error {
		applied = wl
		calls++
		return nil
	}, nil, nil, nil, nil)
	handler := srv.Handler()

	body := map[string]any{
		"watchlist_text": "files:\n  - path: \"~/.ssh/*\"\n  - path: \"~/**/.env\"\nnetwork:\n  - destination: \"github.com:443\"\n",
	}
	bodyJSON, _ := json.Marshal(body)

	req := newTestRequest(http.MethodPut, "/api/settings", bytes.NewReader(bodyJSON))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	if calls != 1 {
		t.Fatalf("watchlist callback calls = %d, want 1", calls)
	}
	if len(applied.Files) != 2 {
		t.Fatalf("applied watchlist files = %d, want 2", len(applied.Files))
	}
	if len(applied.Network) != 1 {
		t.Fatalf("applied watchlist network = %d, want 1", len(applied.Network))
	}
}

func TestUpdateSettingsUpdatesEnforcementPauseWithoutReplacingWatchlist(t *testing.T) {
	var paused bool
	var calls int

	srv, _ := setupTestServerWithHooks(t, nil, nil, nil, nil, func() bool { return paused }, func(next bool) error {
		paused = next
		calls++
		return nil
	})
	handler := srv.Handler()

	initial := srv.store.Get()
	bodyJSON, _ := json.Marshal(map[string]any{
		"enforcement_paused": true,
	})

	req := newTestRequest(http.MethodPut, "/api/settings", bytes.NewReader(bodyJSON))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if calls != 1 {
		t.Fatalf("enforcement callback calls = %d, want 1", calls)
	}
	if !paused {
		t.Fatal("expected enforcement to be paused")
	}
	if got := srv.store.Get(); len(got.Files) != len(initial.Files) || len(got.Network) != len(initial.Network) || len(got.Executables) != len(initial.Executables) {
		t.Fatalf("expected watchlist to remain unchanged, got %#v", got)
	}
}

func TestRespondToPromptRejectsAllowOnce(t *testing.T) {
	var appliedRule *watchlist.Rule
srv, _ := setupTestServerWithHooks(t, func(r watchlist.Rule, e events.Event) {
		appliedRule = &r
}, nil, nil, nil, nil, nil)
	handler := srv.Handler()

	// Trigger a prompt
	e := events.Event{
		Executable: "/usr/bin/cat",
		FilePath:   "/tmp/secret",
		Comm:       "cat",
		Decision:   "denied",
	}
	srv.processor.HandleEvent(e)

	prompts := srv.processor.PendingPrompts()
	if len(prompts) == 0 {
		t.Fatal("expected prompt")
	}
	promptID := prompts[0].ID

	decision := map[string]string{"decision": "allow_once"}
	decisionJSON, _ := json.Marshal(decision)

	req := newTestRequest(http.MethodPost,
		"/api/prompts/"+promptID+"/respond",
		bytes.NewReader(decisionJSON))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}

	if appliedRule != nil {
		t.Fatal("expected onRuleApply callback to not be called")
	}

	pending := srv.processor.PendingPrompts()
	if len(pending) != 1 {
		t.Fatalf("pending prompts = %d, want 1", len(pending))
	}
	if pending[0].Event.Decision != "denied" {
		t.Fatalf("prompt decision = %q, want denied", pending[0].Event.Decision)
	}
}

func TestRespondToNetworkPromptCreatesNetworkRule(t *testing.T) {
	var appliedRule *watchlist.Rule
srv, _ := setupTestServerWithHooks(t, func(r watchlist.Rule, e events.Event) {
		appliedRule = &r
}, nil, nil, nil, nil, nil)
	handler := srv.Handler()

	srv.processor.HandleEvent(events.Event{
		Type:            events.NetworkConnect,
		Executable:      "/usr/bin/curl",
		DestinationIP:   "8.8.8.8",
		DestinationPort: 443,
		Comm:            "curl",
		Decision:        "denied",
	})

	prompts := srv.processor.PendingPrompts()
	if len(prompts) == 0 {
		t.Fatal("expected network prompt")
	}

	decisionJSON, _ := json.Marshal(map[string]string{"decision": "allow"})
	req := newTestRequest(http.MethodPost,
		"/api/prompts/"+prompts[0].ID+"/respond",
		bytes.NewReader(decisionJSON))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if appliedRule == nil {
		t.Fatal("expected onRuleApply callback")
	}
	if appliedRule.Decision != "allow" {
		t.Fatalf("decision = %q, want %q", appliedRule.Decision, "allow")
	}
}

func TestRespondToNetworkPromptPrefersDestinationHost(t *testing.T) {
	var appliedRule *watchlist.Rule
srv, _ := setupTestServerWithHooks(t, func(r watchlist.Rule, e events.Event) {
		appliedRule = &r
}, nil, nil, nil, nil, nil)
	handler := srv.Handler()

	srv.processor.HandleEvent(events.Event{
		Type:            events.NetworkConnect,
		Executable:      "/usr/bin/curl",
		DestinationHost: "api.openai.com",
		DestinationIP:   "8.8.8.8",
		DestinationPort: 443,
		Comm:            "curl",
		Decision:        "denied",
	})

	prompts := srv.processor.PendingPrompts()
	if len(prompts) == 0 {
		t.Fatal("expected network prompt")
	}

	decisionJSON, _ := json.Marshal(map[string]string{"decision": "allow"})
	req := newTestRequest(http.MethodPost,
		"/api/prompts/"+prompts[0].ID+"/respond",
		bytes.NewReader(decisionJSON))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if appliedRule == nil {
		t.Fatal("expected onRuleApply callback")
	}
	if appliedRule.Executable != "/usr/bin/curl" {
		t.Fatalf("executable = %q, want %q", appliedRule.Executable, "/usr/bin/curl")
	}
}

// --- Event action tests ---

func TestAcknowledgeDeniedEventMarksItReviewed(t *testing.T) {
	var updated events.Event
srv, _ := setupTestServerWithHooks(t, nil, nil, nil, func(e events.Event) {
		updated = e
}, nil, nil)
	handler := srv.Handler()

	recorded, ok := srv.processor.RecordEvent(events.Event{
		Type:       events.FileAccess,
		Executable: "/usr/bin/cat",
		FilePath:   "/tmp/secret",
		Decision:   "denied",
		Comm:       "cat",
	})
	if !ok {
		t.Fatal("expected denied event")
	}

	req := newTestRequest(http.MethodPost, "/api/events/"+recorded.ID+"/ack", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	stored, ok := srv.processor.GetEvent(recorded.ID)
	if !ok {
		t.Fatal("expected updated event")
	}
	if stored.NeedsReview {
		t.Fatal("expected acknowledged event to leave review queue")
	}
	if stored.ReviewAction != "ack" {
		t.Fatalf("review action = %q, want %q", stored.ReviewAction, "ack")
	}
	if updated.ID != recorded.ID || updated.ReviewAction != "ack" {
		t.Fatalf("updated event = %+v, want ack update for %q", updated, recorded.ID)
	}
}

func TestSilenceDeniedEventPersistsExactSilenceRule(t *testing.T) {
srv, dir := setupTestServerWithHooks(t, nil, nil, nil, nil, nil, nil)
	handler := srv.Handler()

	recorded, ok := srv.processor.RecordEvent(events.Event{
		Type:       events.FileAccess,
		Executable: "/usr/bin/cat",
		FilePath:   "/tmp/secret",
		Decision:   "denied",
		Comm:       "cat",
	})
	if !ok {
		t.Fatal("expected denied event")
	}

	req := newTestRequest(http.MethodPost, "/api/events/"+recorded.ID+"/silence", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	silenceStore, err := review.NewStore(fmt.Sprintf("%s/event-silences.json", dir))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	if !silenceStore.IsSilenced("/usr/bin/cat", "file", "/tmp/secret") {
		t.Fatal("expected exact silence rule to be persisted")
	}
}

func TestListMutedAlertsReturnsPersistedRules(t *testing.T) {
srv, _ := setupTestServerWithHooks(t, nil, nil, nil, nil, nil, nil)
	handler := srv.Handler()

	first, err := srv.silences.AddExact("/usr/bin/curl", "network", "api.openai.com:443")
	if err != nil {
		t.Fatalf("AddExact(first) error: %v", err)
	}
	second, err := srv.silences.AddExact("/usr/bin/git", "file", "/tmp/secret")
	if err != nil {
		t.Fatalf("AddExact(second) error: %v", err)
	}

	req := newTestRequest(http.MethodGet, "/api/muted-alerts", nil)
	req.Header.Set("Authorization", authHeader())
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var got []review.SilenceRule
	if err := json.NewDecoder(w.Body).Decode(&got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("muted alerts length = %d, want 2", len(got))
	}
	if got[0].ID != first.ID || got[0].Executable != first.Executable {
		t.Fatalf("first muted alert = %+v, want %+v", got[0], first)
	}
	if got[0].ResourceType != first.ResourceType || got[0].ResourceValue != first.ResourceValue {
		t.Fatalf("first muted alert resource = (%q,%q), want (%q,%q)", got[0].ResourceType, got[0].ResourceValue, first.ResourceType, first.ResourceValue)
	}
	if got[1].ID != second.ID || got[1].Executable != second.Executable {
		t.Fatalf("second muted alert = %+v, want %+v", got[1], second)
	}
}

func TestDeleteMutedAlertRemovesRule(t *testing.T) {
srv, dir := setupTestServerWithHooks(t, nil, nil, nil, nil, nil, nil)
	handler := srv.Handler()

	rule, err := srv.silences.AddExact("/usr/bin/curl", "network", "api.openai.com:443")
	if err != nil {
		t.Fatalf("AddExact() error: %v", err)
	}

	req := newTestRequest(http.MethodDelete, "/api/muted-alerts?id="+rule.ID, nil)
	req.Header.Set("Authorization", authHeader())
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	reloaded, err := review.NewStore(fmt.Sprintf("%s/event-silences.json", dir))
	if err != nil {
		t.Fatalf("reload NewStore() error: %v", err)
	}
	if got := reloaded.List(); len(got) != 0 {
		t.Fatalf("reloaded muted alerts = %d, want 0", len(got))
	}
}

func TestAllowDeniedEventCreatesAllowRuleAndMarksReviewed(t *testing.T) {
	var appliedRule *watchlist.Rule
srv, _ := setupTestServerWithHooks(t, func(r watchlist.Rule, e events.Event) {
		appliedRule = &r
}, nil, nil, nil, nil, nil)
	handler := srv.Handler()

	recorded, ok := srv.processor.RecordEvent(events.Event{
		Type:            events.NetworkConnect,
		Executable:      "/usr/bin/curl",
		DestinationHost: "api.openai.com",
		DestinationIP:   "8.8.8.8",
		DestinationPort: 443,
		Decision:        "denied",
		Comm:            "curl",
	})
	if !ok {
		t.Fatal("expected denied event")
	}

	req := newTestRequest(http.MethodPost, "/api/events/"+recorded.ID+"/allow", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if appliedRule == nil {
		t.Fatal("expected onRuleApply callback")
	}
	if appliedRule.Decision != "allow" {
		t.Fatalf("decision = %q, want %q", appliedRule.Decision, "allow")
	}
	stored, ok := srv.processor.GetEvent(recorded.ID)
	if !ok {
		t.Fatal("expected updated event")
	}
	if stored.NeedsReview {
		t.Fatal("expected allowed-future event to leave review queue")
	}
	if stored.ReviewAction != "allow_future" {
		t.Fatalf("review action = %q, want %q", stored.ReviewAction, "allow_future")
	}
}

func TestAllowEventCreatesAllowRuleForNonDeniedEvent(t *testing.T) {
srv, _ := setupTestServerWithHooks(t, nil, nil, nil, nil, nil, nil)
	handler := srv.Handler()

	recorded, ok := srv.processor.RecordEvent(events.Event{
		Type:            events.NetworkConnect,
		Executable:      "/usr/bin/curl",
		DestinationHost: "api.openai.com",
		DestinationIP:   "104.18.33.45",
		DestinationPort: 443,
		Decision:        "allowed",
		Comm:            "curl",
	})
	if !ok {
		t.Fatal("expected event to be recorded")
	}

	req := newTestRequest(http.MethodPost, "/api/events/"+recorded.ID+"/allow", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// Verify a rule was created in the watchlist store
	wl := srv.store.Get()
	found := false
	for _, entry := range wl.Network {
		for _, r := range entry.Rules {
			if r.Executable == "/usr/bin/curl" && r.Decision == "allow" {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("expected allow rule to be created in watchlist store")
	}

	stored, ok := srv.processor.GetEvent(recorded.ID)
	if !ok {
		t.Fatal("expected event to remain recorded")
	}
	if stored.NeedsReview {
		t.Fatal("expected non-denied event to remain out of review")
	}
	if stored.ReviewAction != "" {
		t.Fatalf("review action = %q, want empty", stored.ReviewAction)
	}
}

func TestSilenceEventPersistsExactSilenceRuleForNonDeniedEvent(t *testing.T) {
srv, dir := setupTestServerWithHooks(t, nil, nil, nil, nil, nil, nil)
	handler := srv.Handler()

	recorded, ok := srv.processor.RecordEvent(events.Event{
		Type:            events.NetworkConnect,
		Executable:      "/usr/bin/curl",
		DestinationHost: "api.openai.com",
		DestinationIP:   "104.18.33.45",
		DestinationPort: 443,
		Decision:        "allowed",
		Comm:            "curl",
	})
	if !ok {
		t.Fatal("expected event to be recorded")
	}

	req := newTestRequest(http.MethodPost, "/api/events/"+recorded.ID+"/silence", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	reloaded, err := review.NewStore(fmt.Sprintf("%s/event-silences.json", dir))
	if err != nil {
		t.Fatalf("reload NewStore() error: %v", err)
	}
	if !reloaded.IsSilenced("/usr/bin/curl", "network", "api.openai.com:443") {
		t.Fatal("expected exact silence rule to be persisted")
	}
	stored, ok := srv.processor.GetEvent(recorded.ID)
	if !ok {
		t.Fatal("expected event to remain recorded")
	}
	if stored.ReviewAction != "" {
		t.Fatalf("review action = %q, want empty", stored.ReviewAction)
	}
}

func TestApproveDeniedNetworkEventCreatesAllowRule(t *testing.T) {
srv, _ := setupTestServerWithHooks(t, nil, nil, nil, nil, nil, nil)
	handler := srv.Handler()

	recorded, ok := srv.processor.RecordEvent(events.Event{
		Type:            events.NetworkConnect,
		Executable:      "/usr/bin/nc",
		DestinationHost: "platform.openai.com",
		DestinationIP:   "104.18.33.45",
		DestinationPort: 443,
		Decision:        "denied",
		Comm:            "nc",
	})
	if !ok {
		t.Fatal("expected denied event to be recorded")
	}

	bodyJSON, _ := json.Marshal(map[string]string{"mode": "temporary"})
	req := newTestRequest(http.MethodPost,
		"/api/events/"+recorded.ID+"/approve",
		bytes.NewReader(bodyJSON))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// Verify a rule was created
	wl := srv.store.Get()
	found := false
	for _, entry := range wl.Network {
		for _, r := range entry.Rules {
			if r.Executable == "/usr/bin/nc" && r.Decision == "allow" {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("expected allow rule to be created in watchlist")
	}
}

func TestApproveDeniedNetworkEventUsesIPWhenHostUnknown(t *testing.T) {
srv, _ := setupTestServerWithHooks(t, nil, nil, nil, nil, nil, nil)
	handler := srv.Handler()

	recorded, ok := srv.processor.RecordEvent(events.Event{
		Type:            events.NetworkConnect,
		Executable:      "/usr/bin/nc",
		DestinationIP:   "104.18.33.45",
		DestinationPort: 443,
		Decision:        "denied",
		Comm:            "nc",
	})
	if !ok {
		t.Fatal("expected denied event to be recorded")
	}

	bodyJSON, _ := json.Marshal(map[string]string{"mode": "permanent"})
	req := newTestRequest(http.MethodPost,
		"/api/events/"+recorded.ID+"/approve",
		bytes.NewReader(bodyJSON))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// Verify the network entry uses the IP since no host was provided
	wl := srv.store.Get()
	found := false
	for _, entry := range wl.Network {
		if entry.Destination == "104.18.33.45:443" {
			for _, r := range entry.Rules {
				if r.Executable == "/usr/bin/nc" && r.Decision == "allow" {
					found = true
				}
			}
		}
	}
	if !found {
		t.Fatal("expected allow rule on IP-based entry")
	}
}

func TestApproveDeniedFileEventCreatesAllowRule(t *testing.T) {
	var appliedWatchlist watchlist.Watchlist
srv, _ := setupTestServerWithHooks(t, nil, func(wl watchlist.Watchlist) error {
		appliedWatchlist = wl
		return nil
}, nil, nil, nil, nil)
	handler := srv.Handler()

	recorded, ok := srv.processor.RecordEvent(events.Event{
		Type:       events.FileAccess,
		Executable: "/usr/bin/cat",
		FilePath:   "/tmp/secret",
		Decision:   "denied",
		Comm:       "cat",
	})
	if !ok {
		t.Fatal("expected denied event to be recorded")
	}

	bodyJSON, _ := json.Marshal(map[string]string{"mode": "temporary"})
	req := newTestRequest(http.MethodPost,
		"/api/events/"+recorded.ID+"/approve",
		bytes.NewReader(bodyJSON))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// Verify the rule exists in the applied watchlist
	found := false
	for _, entry := range appliedWatchlist.Files {
		if entry.Path == "/tmp/secret" {
			for _, r := range entry.Rules {
				if r.Executable == "/usr/bin/cat" && r.Decision == "allow" {
					found = true
				}
			}
		}
	}
	if !found {
		t.Fatal("expected allow rule for /tmp/secret in applied watchlist")
	}
}

// --- Block future requests tests ---

func TestBlockFutureRequestsCreatesFileDenyRule(t *testing.T) {
srv, _ := setupTestServerWithHooks(t, nil, nil, nil, nil, nil, nil)
	handler := srv.Handler()

	recorded, ok := srv.processor.RecordEvent(events.Event{
		Type:       events.FileAccess,
		Executable: "/usr/bin/cat",
		FilePath:   "/tmp/secret",
		Decision:   "allowed",
		Comm:       "cat",
	})
	if !ok {
		t.Fatal("expected event to be recorded")
	}

	req := newTestRequest(http.MethodPost, "/api/events/"+recorded.ID+"/block", bytes.NewReader([]byte("{}")))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var returned watchlist.Rule
	if err := json.NewDecoder(w.Body).Decode(&returned); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if returned.Decision != "deny" {
		t.Fatalf("decision = %q, want deny", returned.Decision)
	}
	if returned.Executable != "/usr/bin/cat" {
		t.Fatalf("executable = %q, want %q", returned.Executable, "/usr/bin/cat")
	}
}

func TestBlockFutureRequestsMarksDeniedReviewEventReviewed(t *testing.T) {
srv, _ := setupTestServerWithHooks(t, nil, nil, nil, nil, nil, nil)
	handler := srv.Handler()

	recorded, ok := srv.processor.RecordEvent(events.Event{
		Type:       events.FileAccess,
		Executable: "/usr/bin/cat",
		FilePath:   "/tmp/secret",
		Decision:   "denied",
		Comm:       "cat",
	})
	if !ok {
		t.Fatal("expected denied event to be recorded")
	}

	req := newTestRequest(http.MethodPost, "/api/events/"+recorded.ID+"/block", bytes.NewReader([]byte("{}")))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	stored, ok := srv.processor.GetEvent(recorded.ID)
	if !ok {
		t.Fatal("expected updated event")
	}
	if stored.NeedsReview {
		t.Fatal("expected blocked event to leave review queue")
	}
	if stored.ReviewAction != "deny_future" {
		t.Fatalf("review action = %q, want %q", stored.ReviewAction, "deny_future")
	}
}

func TestBlockFutureRequestsCreatesNetworkDenyRule(t *testing.T) {
srv, _ := setupTestServerWithHooks(t, nil, nil, nil, nil, nil, nil)
	handler := srv.Handler()

	recorded, ok := srv.processor.RecordEvent(events.Event{
		Type:            events.NetworkConnect,
		Executable:      "/usr/bin/curl",
		DestinationHost: "api.openai.com",
		DestinationIP:   "104.18.33.45",
		DestinationPort: 443,
		Decision:        "allowed",
		Comm:            "curl",
	})
	if !ok {
		t.Fatal("expected event to be recorded")
	}

	req := newTestRequest(http.MethodPost, "/api/events/"+recorded.ID+"/block", bytes.NewReader([]byte("{}")))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var returned watchlist.Rule
	if err := json.NewDecoder(w.Body).Decode(&returned); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if returned.Decision != "deny" {
		t.Fatalf("decision = %q, want deny", returned.Decision)
	}
}

func TestBlockFutureRequestsResolvesExecutableFromCommandWhenMissing(t *testing.T) {
	expectedExecutable, err := exec.LookPath("cat")
	if err != nil {
		t.Skipf("exec.LookPath(cat): %v", err)
	}

srv, _ := setupTestServerWithHooks(t, nil, nil, nil, nil, nil, nil)
	handler := srv.Handler()

	recorded, ok := srv.processor.RecordEvent(events.Event{
		Type:     events.FileAccess,
		PID:      0,
		FilePath: "/tmp/secret",
		Decision: "allowed",
		Comm:     "cat",
	})
	if !ok {
		t.Fatal("expected event to be recorded")
	}

	req := newTestRequest(http.MethodPost, "/api/events/"+recorded.ID+"/block", bytes.NewReader([]byte("{}")))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var returned watchlist.Rule
	if err := json.NewDecoder(w.Body).Decode(&returned); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if returned.Executable != expectedExecutable {
		t.Fatalf("executable = %q, want %q", returned.Executable, expectedExecutable)
	}
}

func TestRespondToPromptResolvesExecutableFromCommandWhenMissing(t *testing.T) {
	expectedExecutable, err := exec.LookPath("cat")
	if err != nil {
		t.Skipf("exec.LookPath(cat): %v", err)
	}

	var appliedRule *watchlist.Rule
srv, _ := setupTestServerWithHooks(t, func(r watchlist.Rule, e events.Event) {
		appliedRule = &r
}, nil, nil, nil, nil, nil)
	handler := srv.Handler()

	srv.processor.HandleEvent(events.Event{
		Type:     events.FileAccess,
		PID:      0,
		FilePath: "/tmp/secret",
		Comm:     "cat",
		Decision: "denied",
	})

	prompts := srv.processor.PendingPrompts()
	if len(prompts) != 1 {
		t.Fatalf("expected 1 prompt, got %d", len(prompts))
	}

	decisionJSON, _ := json.Marshal(map[string]string{"decision": "deny"})
	req := newTestRequest(http.MethodPost,
		"/api/prompts/"+prompts[0].ID+"/respond",
		bytes.NewReader(decisionJSON))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	if appliedRule == nil {
		t.Fatal("expected onRuleApply callback")
	}
	if appliedRule.Executable != expectedExecutable {
		t.Fatalf("executable = %q, want %q", appliedRule.Executable, expectedExecutable)
	}
}

func TestUpdateAndRemoveRuleReloadWatchlist(t *testing.T) {
	var reloadCalls int
	srv, _ := setupTestServerWithHooks(t, nil, func(wl watchlist.Watchlist) error {
		reloadCalls++
		return nil
	}, nil, nil, nil, nil)
	handler := srv.Handler()

	entry, err := srv.store.AddEntry("files", watchlist.WatchlistEntry{Path: "/tmp/secret"})
	if err != nil {
		t.Fatalf("AddEntry() error: %v", err)
	}
	rule, err := srv.store.AddRule("files", entry.ID, watchlist.Rule{
		Executable: "/usr/bin/cat",
		Decision:   "deny",
	})
	if err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}

	updateJSON, _ := json.Marshal(watchlist.Rule{
		Executable: "/usr/bin/cat",
		Decision:   "allow",
		NoTaint:    true,
	})
	req := newTestRequest(http.MethodPut, "/api/watchlist/rules/"+rule.ID, bytes.NewReader(updateJSON))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("UpdateRule status = %d, want 200: %s", w.Code, w.Body.String())
	}
	if reloadCalls != 1 {
		t.Fatalf("reloadCalls after UpdateRule = %d, want 1", reloadCalls)
	}

	reqDel := newTestRequest(http.MethodDelete, "/api/watchlist/rules/"+rule.ID, nil)
	reqDel.Header.Set("Authorization", authHeader())
	wDel := httptest.NewRecorder()
	handler.ServeHTTP(wDel, reqDel)
	if wDel.Code != http.StatusOK {
		t.Fatalf("RemoveRule status = %d, want 200: %s", wDel.Code, wDel.Body.String())
	}
	if reloadCalls != 2 {
		t.Fatalf("reloadCalls after RemoveRule = %d, want 2", reloadCalls)
	}
}

func TestUpdateSettingsAllowsExplicitEmptyWatchlist(t *testing.T) {
	var applied watchlist.Watchlist
	var calls int
	srv, _ := setupTestServerWithHooks(t, nil, func(wl watchlist.Watchlist) error {
		applied = wl
		calls++
		return nil
	}, nil, nil, nil, nil)
	handler := srv.Handler()

	if len(srv.store.Get().Files) == 0 {
		t.Fatal("expected non-empty initial watchlist")
	}

	req := newTestRequest(http.MethodPut, "/api/settings", bytes.NewReader([]byte(`{"watchlist":{}}`)))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if calls != 1 {
		t.Fatalf("watchlist callback calls = %d, want 1", calls)
	}
	if len(applied.Files) != 0 || len(applied.Network) != 0 || len(applied.Executables) != 0 {
		t.Fatalf("expected empty applied watchlist, got %#v", applied)
	}
	stored := srv.store.Get()
	if len(stored.Files) != 0 || len(stored.Network) != 0 || len(stored.Executables) != 0 {
		t.Fatalf("expected empty stored watchlist, got %#v", stored)
	}
}

func TestTaintManagementEndpoints(t *testing.T) {
	srv := setupTestServer(t)
	var untaintedPID uint32
	var removedPath string
	var cleared bool

	srv.SetTaintActions(
		func(pid uint32) (bool, error) {
			untaintedPID = pid
			return pid == 4242, nil
		},
		func(path string) (bool, error) {
			removedPath = path
			return path == "/tmp/derived.secret", nil
		},
		func() error {
			cleared = true
			return nil
		},
	)
	handler := srv.Handler()

	// Invalid PID -> 400
	for _, invalid := range []string{"0", "abc", "12/34"} {
		req := newTestRequest(http.MethodDelete, "/api/taint/processes/"+invalid, nil)
		req.Header.Set("Authorization", authHeader())
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("DELETE /api/taint/processes/%s status = %d, want 400", invalid, w.Code)
		}
	}

	// Missing PID -> 404
	req := newTestRequest(http.MethodDelete, "/api/taint/processes/9999", nil)
	req.Header.Set("Authorization", authHeader())
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing pid status = %d, want 404", w.Code)
	}

	// Valid PID -> 200
	req = newTestRequest(http.MethodDelete, "/api/taint/processes/4242", nil)
	req.Header.Set("Authorization", authHeader())
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK || untaintedPID != 4242 {
		t.Fatalf("DELETE valid pid = (%d, pid=%d), want (200, 4242)", w.Code, untaintedPID)
	}

	// Missing file path query -> 400
	req = newTestRequest(http.MethodDelete, "/api/taint/files", nil)
	req.Header.Set("Authorization", authHeader())
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("DELETE empty file path status = %d, want 400", w.Code)
	}

	// Missing derived file -> 404
	req = newTestRequest(http.MethodDelete, "/api/taint/files?path=/tmp/nope", nil)
	req.Header.Set("Authorization", authHeader())
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing derived file status = %d, want 404", w.Code)
	}

	// Existing derived file -> 200
	req = newTestRequest(http.MethodDelete, "/api/taint/files?path=/tmp/derived.secret", nil)
	req.Header.Set("Authorization", authHeader())
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK || removedPath != "/tmp/derived.secret" {
		t.Fatalf("DELETE valid derived file = (%d, %q), want (200, /tmp/derived.secret)", w.Code, removedPath)
	}

	// Clear taint -> 200
	req = newTestRequest(http.MethodPost, "/api/taint/clear", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Authorization", authHeader())
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !cleared {
		t.Fatalf("POST /api/taint/clear = (%d, cleared=%v), want (200, true)", w.Code, cleared)
	}
}

func TestTrustEventCreatesNoTaintRuleUntaintsAndReviews(t *testing.T) {
	var appliedRule *watchlist.Rule
	var reloaded bool
	var updatedEvent events.Event
	var untaintedPID uint32

	srv, _ := setupTestServerWithHooks(
		t,
		func(r watchlist.Rule, e events.Event) { appliedRule = &r },
		func(wl watchlist.Watchlist) error { reloaded = true; return nil },
		nil,
		func(e events.Event) { updatedEvent = e },
		nil,
		nil,
	)
	srv.SetTaintActions(func(pid uint32) (bool, error) {
		untaintedPID = pid
		return true, nil
	}, nil, nil)
	handler := srv.Handler()

	// Missing event -> 404
	reqMissing := newTestRequest(http.MethodPost, "/api/events/does-not-exist/trust", nil)
	reqMissing.Header.Set("Authorization", authHeader())
	wMissing := httptest.NewRecorder()
	handler.ServeHTTP(wMissing, reqMissing)
	if wMissing.Code != http.StatusNotFound {
		t.Fatalf("missing event status = %d, want 404", wMissing.Code)
	}

	// Network event -> 400
	netEvt, ok := srv.processor.RecordEvent(events.Event{
		Type:            events.NetworkConnect,
		PID:             111,
		Executable:      "/usr/bin/curl",
		DestinationIP:   "1.2.3.4",
		DestinationPort: 443,
		Decision:        "denied",
	})
	if !ok {
		t.Fatal("expected network event")
	}
	reqNet := newTestRequest(http.MethodPost, "/api/events/"+netEvt.ID+"/trust", nil)
	reqNet.Header.Set("Authorization", authHeader())
	wNet := httptest.NewRecorder()
	handler.ServeHTTP(wNet, reqNet)
	if wNet.Code != http.StatusBadRequest {
		t.Fatalf("network event trust status = %d, want 400", wNet.Code)
	}

	// Allowed file event -> creates allow+NoTaint rule, untaints PID, marks reviewed allow_trust
	fileEvt, ok := srv.processor.RecordEvent(events.Event{
		Type:       events.FileAccess,
		PID:        777,
		Executable: "/usr/bin/cat",
		FilePath:   "/home/victor/.aws/credentials",
		Decision:   "allowed",
		Tainted:    true,
	})
	if !ok {
		t.Fatal("expected file event")
	}

	reqFile := newTestRequest(http.MethodPost, "/api/events/"+fileEvt.ID+"/trust", bytes.NewReader([]byte(`{}`)))
	reqFile.Header.Set("Authorization", authHeader())
	wFile := httptest.NewRecorder()
	handler.ServeHTTP(wFile, reqFile)
	if wFile.Code != http.StatusOK {
		t.Fatalf("file event trust status = %d, want 200: %s", wFile.Code, wFile.Body.String())
	}

	if !reloaded {
		t.Fatal("expected watchlist reload")
	}
	if appliedRule == nil || appliedRule.Decision != "allow" || !appliedRule.NoTaint {
		t.Fatalf("appliedRule = %+v, want allow with NoTaint=true", appliedRule)
	}
	if untaintedPID != 777 {
		t.Fatalf("untaintedPID = %d, want 777", untaintedPID)
	}
	if updatedEvent.ID != fileEvt.ID || updatedEvent.ReviewAction != "allow_trust" {
		t.Fatalf("updatedEvent = %+v, want allow_trust for %s", updatedEvent, fileEvt.ID)
	}
	if !srv.store.ShouldSkipTaint("/usr/bin/cat", "/home/victor/.aws/credentials") {
		t.Fatal("expected store.ShouldSkipTaint to be true after trust")
	}
}

func TestBlockEventCallsOnRuleApply(t *testing.T) {
	var appliedRule *watchlist.Rule
	var appliedEvent events.Event
	srv, _ := setupTestServerWithHooks(t, func(r watchlist.Rule, e events.Event) {
		rCopy := r
		appliedRule = &rCopy
		appliedEvent = e
	}, nil, nil, nil, nil, nil)
	handler := srv.Handler()

	recorded, ok := srv.processor.RecordEvent(events.Event{
		Type:       events.FileAccess,
		PID:        4242,
		Executable: "/usr/bin/cat",
		FilePath:   "/tmp/secret",
		Decision:   "allowed",
		Comm:       "cat",
	})
	if !ok {
		t.Fatal("expected event to be recorded")
	}

	req := newTestRequest(http.MethodPost, "/api/events/"+recorded.ID+"/block", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if appliedRule == nil {
		t.Fatal("expected onRuleApply to be called by BlockEvent")
	}
	if appliedRule.Decision != "deny" || appliedRule.Executable != "/usr/bin/cat" {
		t.Fatalf("appliedRule = %+v, want deny for /usr/bin/cat", appliedRule)
	}
	if appliedEvent.ID != recorded.ID || appliedEvent.PID != 4242 {
		t.Fatalf("appliedEvent = %+v, want event ID %q PID 4242", appliedEvent, recorded.ID)
	}
}

func TestUpdateRulePreservesOrderAndExpiresWhenOmitted(t *testing.T) {
	srv := setupTestServer(t)
	handler := srv.Handler()

	entry, err := srv.store.AddEntry("files", watchlist.WatchlistEntry{Path: "/tmp/ordered"})
	if err != nil {
		t.Fatalf("AddEntry() error: %v", err)
	}
	exp := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second)
	created, err := srv.store.AddRule("files", entry.ID, watchlist.Rule{
		Executable: "/usr/bin/cat",
		Decision:   "allow",
		Order:      7,
		Expires:    &exp,
	})
	if err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}

	// PUT without order or expires should preserve both.
	req := newTestRequest(http.MethodPut, "/api/watchlist/rules/"+created.ID, bytes.NewReader([]byte(`{"executable":"/usr/bin/cat","decision":"deny"}`)))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("UpdateRule status = %d, want 200: %s", w.Code, w.Body.String())
	}

	_, updated, found := findRuleWithSection(srv.store.Get(), created.ID)
	if !found {
		t.Fatal("expected updated rule to exist")
	}
	if updated.Decision != "deny" {
		t.Fatalf("decision = %q, want deny", updated.Decision)
	}
	if updated.Order != 7 {
		t.Fatalf("order = %d, want 7 (preserved)", updated.Order)
	}
	if updated.Expires == nil || !updated.Expires.Equal(exp) {
		t.Fatalf("expires = %v, want %v (preserved)", updated.Expires, exp)
	}

	// Explicit order and null expires should update/clear them.
	req2 := newTestRequest(http.MethodPut, "/api/watchlist/rules/"+created.ID, bytes.NewReader([]byte(`{"executable":"/usr/bin/cat","decision":"allow","order":3,"expires":null}`)))
	req2.Header.Set("Authorization", authHeader())
	req2.Header.Set("Content-Type", "application/json")
	w2 := httptest.NewRecorder()
	handler.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("second UpdateRule status = %d, want 200: %s", w2.Code, w2.Body.String())
	}

	_, updated2, found := findRuleWithSection(srv.store.Get(), created.ID)
	if !found {
		t.Fatal("expected updated rule to exist")
	}
	if updated2.Order != 3 {
		t.Fatalf("order = %d, want 3", updated2.Order)
	}
	if updated2.Expires != nil {
		t.Fatalf("expires = %v, want nil", updated2.Expires)
	}
}

func TestRequestBodySizeLimits(t *testing.T) {
	srv := setupTestServer(t)
	handler := srv.Handler()

	entry, err := srv.store.AddEntry("files", watchlist.WatchlistEntry{Path: "/tmp/sized"})
	if err != nil {
		t.Fatalf("AddEntry() error: %v", err)
	}
	rule, err := srv.store.AddRule("files", entry.ID, watchlist.Rule{Executable: "/usr/bin/cat", Decision: "allow"})
	if err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}
	srv.processor.HandleEvent(events.Event{
		Executable: "/usr/bin/cat",
		FilePath:   "/tmp/sized",
		Decision:   "denied",
	})
	prompts := srv.processor.PendingPrompts()
	if len(prompts) != 1 {
		t.Fatalf("expected 1 prompt, got %d", len(prompts))
	}

	oversizedJSON := []byte(`{"path":"` + strings.Repeat("a", int(maxJSONBodyBytes)+1024) + `"}`)
	jsonEndpoints := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/watchlist/files"},
		{http.MethodPost, "/api/watchlist/files/" + entry.ID + "/rules"},
		{http.MethodPut, "/api/watchlist/rules/" + rule.ID},
		{http.MethodPut, "/api/watchlist/files/" + entry.ID + "/rules/reorder"},
		{http.MethodPost, "/api/prompts/" + prompts[0].ID + "/respond"},
	}
	for _, tc := range jsonEndpoints {
		t.Run(tc.method+"_"+tc.path, func(t *testing.T) {
			req := newTestRequest(tc.method, tc.path, bytes.NewReader(oversizedJSON))
			req.Header.Set("Authorization", authHeader())
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("%s %s status = %d, want 413", tc.method, tc.path, w.Code)
			}
		})
	}

	oversizedSettings := []byte(`{"watchlist_text":"` + strings.Repeat("a", int(maxSettingsBodyBytes)+1024) + `"}`)
	req := newTestRequest(http.MethodPut, "/api/settings", bytes.NewReader(oversizedSettings))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("PUT /api/settings oversized status = %d, want 413", w.Code)
	}
}

func TestRespondToPromptPersistsBeforeConsumingAndReturns409OnDuplicate(t *testing.T) {
	failReload := true
	var updatedEvents []events.Event

	srv, _ := setupTestServerWithHooks(
		t,
		nil,
		func(wl watchlist.Watchlist) error {
			if failReload {
				return errors.New("reload boom")
			}
			return nil
		},
		nil,
		func(e events.Event) {
			updatedEvents = append(updatedEvents, e)
		},
		nil,
		nil,
	)
	handler := srv.Handler()

	srv.processor.HandleEvent(events.Event{
		Executable: "/usr/bin/cat",
		FilePath:   "/tmp/retryable",
		Comm:       "cat",
		Decision:   "denied",
	})
	prompts := srv.processor.PendingPrompts()
	if len(prompts) != 1 {
		t.Fatalf("expected 1 prompt, got %d", len(prompts))
	}
	promptID := prompts[0].ID

	// First attempt fails reload -> 500, prompt must remain pending & retryable.
	req1 := newTestRequest(http.MethodPost, "/api/prompts/"+promptID+"/respond", bytes.NewReader([]byte(`{"decision":"allow"}`)))
	req1.Header.Set("Authorization", authHeader())
	w1 := httptest.NewRecorder()
	handler.ServeHTTP(w1, req1)
	if w1.Code != http.StatusInternalServerError {
		t.Fatalf("failed reload status = %d, want 500", w1.Code)
	}
	if len(srv.processor.PendingPrompts()) != 1 {
		t.Fatalf("expected prompt to remain pending after failed reload")
	}

	// Retry once reload succeeds -> 200, onEventUpdated called.
	failReload = false
	req2 := newTestRequest(http.MethodPost, "/api/prompts/"+promptID+"/respond", bytes.NewReader([]byte(`{"decision":"allow"}`)))
	req2.Header.Set("Authorization", authHeader())
	w2 := httptest.NewRecorder()
	handler.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("retry status = %d, want 200: %s", w2.Code, w2.Body.String())
	}
	if len(updatedEvents) != 1 || updatedEvents[0].ID != promptID {
		t.Fatalf("expected onEventUpdated for %q, got %+v", promptID, updatedEvents)
	}

	// Duplicate respond -> 409 Conflict.
	req3 := newTestRequest(http.MethodPost, "/api/prompts/"+promptID+"/respond", bytes.NewReader([]byte(`{"decision":"deny"}`)))
	req3.Header.Set("Authorization", authHeader())
	w3 := httptest.NewRecorder()
	handler.ServeHTTP(w3, req3)
	if w3.Code != http.StatusConflict {
		t.Fatalf("duplicate respond status = %d, want 409: %s", w3.Code, w3.Body.String())
	}
}

func TestWatchlistInputValidation(t *testing.T) {
	srv := setupTestServer(t)
	handler := srv.Handler()

	// Empty path/destination rejected.
	for _, tc := range []struct {
		section string
		body    string
	}{
		{"files", `{"path":"   "}`},
		{"executables", `{"path":""}`},
		{"network", `{"destination":"  "}`},
		{"files", `{"id":"bad/id","path":"/tmp/x"}`},
		{"files", `{"id":"bad\"id","path":"/tmp/x"}`},
		{"files", `{"id":"bad'id","path":"/tmp/x"}`},
		{"files", `{"id":"bad\\id","path":"/tmp/x"}`},
		{"files", `{"id":"bad id","path":"/tmp/x"}`},
	} {
		req := newTestRequest(http.MethodPost, "/api/watchlist/"+tc.section, bytes.NewReader([]byte(tc.body)))
		req.Header.Set("Authorization", authHeader())
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("POST /api/watchlist/%s body=%s status=%d, want 400", tc.section, tc.body, w.Code)
		}
	}

	fileEntry, err := srv.store.AddEntry("files", watchlist.WatchlistEntry{Path: "/tmp/val-file"})
	if err != nil {
		t.Fatalf("AddEntry(files) error: %v", err)
	}
	netEntry, err := srv.store.AddEntry("network", watchlist.WatchlistEntry{Destination: "example.org:443"})
	if err != nil {
		t.Fatalf("AddEntry(network) error: %v", err)
	}
	exeEntry, err := srv.store.AddEntry("executables", watchlist.WatchlistEntry{Path: "/usr/bin/curl"})
	if err != nil {
		t.Fatalf("AddEntry(executables) error: %v", err)
	}

	// Invalid rule payloads rejected on AddRule.
	badRules := []struct {
		path string
		body string
	}{
		{"/api/watchlist/files/" + fileEntry.ID + "/rules", `{"executable":"/usr/bin/cat","decision":"maybe"}`},
		{"/api/watchlist/files/" + fileEntry.ID + "/rules", `{"executable":"/usr/bin/cat","decision":""}`},
		{"/api/watchlist/files/" + fileEntry.ID + "/rules", `{"executable":"/usr/bin/cat","decision":"deny","no_taint":true}`},
		{"/api/watchlist/files/" + fileEntry.ID + "/rules", `{"executable":"/usr/bin/cat","decision":"allow","type":"network"}`},
		{"/api/watchlist/files/" + fileEntry.ID + "/rules", `{"id":"bad id","executable":"/usr/bin/cat","decision":"allow"}`},
		{"/api/watchlist/network/" + netEntry.ID + "/rules", `{"executable":"/usr/bin/curl","decision":"allow","no_taint":true}`},
		{"/api/watchlist/network/" + netEntry.ID + "/rules", `{"executable":"/usr/bin/curl","decision":"allow","type":"file"}`},
		{"/api/watchlist/executables/" + exeEntry.ID + "/rules", `{"resource":"/tmp/a","decision":"allow","type":"dns"}`},
		{"/api/watchlist/executables/" + exeEntry.ID + "/rules", `{"resource":"/tmp/a","decision":"allow"}`},
		{"/api/watchlist/executables/" + exeEntry.ID + "/rules", `{"resource":"example.org:443","decision":"allow","type":"network","no_taint":true}`},
	}
	for _, tc := range badRules {
		req := newTestRequest(http.MethodPost, tc.path, bytes.NewReader([]byte(tc.body)))
		req.Header.Set("Authorization", authHeader())
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("POST %s body=%s status=%d, want 400", tc.path, tc.body, w.Code)
		}
	}

	// Valid rule on files can be updated, but invalid update (e.g., no_taint on deny) is rejected with 400.
	validRule, err := srv.store.AddRule("files", fileEntry.ID, watchlist.Rule{Executable: "/usr/bin/cat", Decision: "allow"})
	if err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}
	reqBadUpdate := newTestRequest(http.MethodPut, "/api/watchlist/rules/"+validRule.ID, bytes.NewReader([]byte(`{"executable":"/usr/bin/cat","decision":"deny","no_taint":true}`)))
	reqBadUpdate.Header.Set("Authorization", authHeader())
	wBadUpdate := httptest.NewRecorder()
	handler.ServeHTTP(wBadUpdate, reqBadUpdate)
	if wBadUpdate.Code != http.StatusBadRequest {
		t.Fatalf("PUT invalid no_taint status = %d, want 400", wBadUpdate.Code)
	}
}

func TestUpdateSettingsEmptyWatchlistTextClearsWatchlist(t *testing.T) {
	srv := setupTestServer(t)
	handler := srv.Handler()

	if len(srv.store.Get().Files) == 0 {
		t.Fatal("expected non-empty initial watchlist")
	}

	req := newTestRequest(http.MethodPut, "/api/settings", bytes.NewReader([]byte(`{"watchlist_text":""}`)))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings empty watchlist_text status = %d, want 200: %s", w.Code, w.Body.String())
	}

	got := srv.store.Get()
	if len(got.Files) != 0 || len(got.Network) != 0 || len(got.Executables) != 0 {
		t.Fatalf("expected empty watchlist after empty watchlist_text, got %#v", got)
	}
}

func TestUpdateSettingsSerializesConcurrentUpdatesAndRollback(t *testing.T) {
	var mu sync.Mutex
	inFlight := 0
	maxInFlight := 0

	srv, _ := setupTestServerWithHooks(t, nil, func(wl watchlist.Watchlist) error {
		mu.Lock()
		inFlight++
		if inFlight > maxInFlight {
			maxInFlight = inFlight
		}
		mu.Unlock()
		time.Sleep(15 * time.Millisecond)
		mu.Lock()
		inFlight--
		mu.Unlock()
		if len(wl.Files) == 1 && wl.Files[0].Path == "/fail/me" {
			return errors.New("simulated reload failure")
		}
		return nil
	}, nil, nil, nil, nil)
	handler := srv.Handler()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		req := newTestRequest(http.MethodPut, "/api/settings", bytes.NewReader([]byte(`{"watchlist_text":"files:\n  - path: /fail/me\n"}`)))
		req.Header.Set("Authorization", authHeader())
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusInternalServerError {
			t.Errorf("failing update status = %d, want 500", w.Code)
		}
	}()
	go func() {
		defer wg.Done()
		req := newTestRequest(http.MethodPut, "/api/settings", bytes.NewReader([]byte(`{"watchlist_text":"files:\n  - path: /keep/me\n"}`)))
		req.Header.Set("Authorization", authHeader())
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Errorf("succeeding update status = %d, want 200", w.Code)
		}
	}()
	wg.Wait()

	if maxInFlight > 1 {
		t.Fatalf("max concurrent UpdateSettings callbacks = %d, want 1", maxInFlight)
	}
	got := srv.store.Get()
	if len(got.Files) != 1 || got.Files[0].Path != "/keep/me" {
		t.Fatalf("final watchlist = %#v, want single /keep/me entry", got)
	}
}
