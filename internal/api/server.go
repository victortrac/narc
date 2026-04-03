package api

import (
	"context"
	"fmt"
	"io/fs"
	"net/http"
	"strings"

	"github.com/victortrac/narc/internal/auth"
	"github.com/victortrac/narc/internal/events"
	"github.com/victortrac/narc/internal/review"
	"github.com/victortrac/narc/internal/watchlist"
	"github.com/victortrac/narc/web"
)

// Server is the HTTP API server for the NARC daemon.
type Server struct {
	store     *watchlist.Store
	silences  *review.Store
	processor *events.Processor
	hub       *Hub
	handlers  *Handlers
	token     string
	port      int
}

type settingsSnapshot struct {
	Watchlist         watchlist.Watchlist `json:"watchlist"`
	WatchlistText     string              `json:"watchlist_text"`
	EnforcementPaused bool                `json:"enforcement_paused"`
}

// NewServer creates a new Server with the given dependencies.
func NewServer(store *watchlist.Store, silenceStore *review.Store, processor *events.Processor, token string, port int, configDir string, onRuleApply RuleAppliedFunc, onWatchlistUpdate WatchlistUpdatedFunc, onTaintSnapshot TaintSnapshotFunc, onEventUpdated EventUpdatedFunc, enforcementPaused EnforcementPausedFunc, onEnforcementUpdate EnforcementUpdateFunc) *Server {
	hub := NewHub()
	originalWatchlistUpdate := onWatchlistUpdate
	onWatchlistUpdate = func(w watchlist.Watchlist) error {
		if originalWatchlistUpdate != nil {
			if err := originalWatchlistUpdate(w); err != nil {
				return err
			}
		}
		payload, err := settingsPayload(store, enforcementPaused)
		if err != nil {
			return err
		}
		hub.BroadcastTyped("settings_update", payload)
		return nil
	}
	if onEventUpdated == nil {
		onEventUpdated = func(e events.Event) {
			hub.BroadcastTyped("event_update", e)
		}
	}
	handlers := NewHandlers(store, silenceStore, processor, configDir, onRuleApply, onWatchlistUpdate, onTaintSnapshot, onEventUpdated, enforcementPaused, onEnforcementUpdate)

	return &Server{
		store:     store,
		silences:  silenceStore,
		processor: processor,
		hub:       hub,
		handlers:  handlers,
		token:     token,
		port:      port,
	}
}

func settingsPayload(store *watchlist.Store, enforcementPaused EnforcementPausedFunc) (settingsSnapshot, error) {
	if store == nil {
		return settingsSnapshot{}, nil
	}

	watchlistText, err := store.GetText()
	if err != nil {
		return settingsSnapshot{}, err
	}

	return settingsSnapshot{
		Watchlist:         store.Get(),
		WatchlistText:     watchlistText,
		EnforcementPaused: enforcementPaused != nil && enforcementPaused(),
	}, nil
}

// Handler returns an http.Handler with all routes wired up and auth middleware applied.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	authMiddleware := auth.Middleware(s.token)

	// WebSocket endpoint — origin-checked upgrade plus first-message auth handshake.
	mux.HandleFunc("/api/events/ws", func(w http.ResponseWriter, r *http.Request) {
		s.hub.HandleWS(w, r, s.token)
	})

	// All other /api/ routes go through Bearer token auth middleware
	apiHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		method := r.Method

		switch {
		case path == "/api/muted-alerts" && method == http.MethodGet:
			s.handlers.ListMutedAlerts(w, r)

		case path == "/api/muted-alerts" && method == http.MethodDelete:
			s.handlers.DeleteMutedAlert(w, r)

		// Event endpoint
		case path == "/api/events" && method == http.MethodGet:
			s.handlers.ListEvents(w, r)

		case strings.HasPrefix(path, "/api/events/") && strings.HasSuffix(path, "/approve") && method == http.MethodPost:
			s.handlers.ApproveEvent(w, r)

		case strings.HasPrefix(path, "/api/events/") && strings.HasSuffix(path, "/block") && method == http.MethodPost:
			s.handlers.BlockEvent(w, r)

		case strings.HasPrefix(path, "/api/events/") && strings.HasSuffix(path, "/ack") && method == http.MethodPost:
			s.handlers.AcknowledgeEvent(w, r)

		case strings.HasPrefix(path, "/api/events/") && strings.HasSuffix(path, "/silence") && method == http.MethodPost:
			s.handlers.SilenceEvent(w, r)

		case strings.HasPrefix(path, "/api/events/") && strings.HasSuffix(path, "/allow") && method == http.MethodPost:
			s.handlers.ApproveEvent(w, r)

		case path == "/api/taint" && method == http.MethodGet:
			s.handlers.ListTaint(w, r)

		// Prompt endpoints
		case path == "/api/prompts" && method == http.MethodGet:
			s.handlers.ListPrompts(w, r)

		case strings.HasPrefix(path, "/api/prompts/") && strings.HasSuffix(path, "/respond") && method == http.MethodPost:
			s.handlers.RespondToPrompt(w, r)

		// Settings endpoints
		case path == "/api/settings" && method == http.MethodGet:
			s.handlers.ListSettings(w, r)

		case path == "/api/settings" && method == http.MethodPut:
			s.handlers.UpdateSettings(w, r)

		// Rule CRUD
		case strings.HasPrefix(path, "/api/watchlist/rules/") && method == http.MethodPut:
			ruleID := strings.TrimPrefix(path, "/api/watchlist/rules/")
			s.handlers.UpdateRule(w, r, ruleID)
		case strings.HasPrefix(path, "/api/watchlist/rules/") && method == http.MethodDelete:
			ruleID := strings.TrimPrefix(path, "/api/watchlist/rules/")
			s.handlers.RemoveRule(w, r, ruleID)
		// Reorder rules (must come before generic rules POST)
		case matchWatchlistRulesReorderPath(path) && method == http.MethodPut:
			section, entryID := parseWatchlistRulesPath(strings.TrimSuffix(path, "/reorder"))
			s.handlers.ReorderRules(w, r, section, entryID)
		// Entry + rules (must come after /rules/ routes)
		case matchWatchlistRulesPath(path) && method == http.MethodPost:
			section, entryID := parseWatchlistRulesPath(path)
			s.handlers.AddRule(w, r, section, entryID)
		case strings.HasPrefix(path, "/api/watchlist/") && method == http.MethodPost:
			section := strings.TrimPrefix(path, "/api/watchlist/")
			s.handlers.AddWatchlistEntry(w, r, section)
		case strings.HasPrefix(path, "/api/watchlist/") && method == http.MethodDelete:
			parts := strings.SplitN(strings.TrimPrefix(path, "/api/watchlist/"), "/", 2)
			if len(parts) == 2 {
				s.handlers.RemoveWatchlistEntry(w, r, parts[0], parts[1])
			}

		default:
			http.NotFound(w, r)
		}
	})

	mux.Handle("/api/muted-alerts", authMiddleware(apiHandler))
	mux.Handle("/api/muted-alerts/", authMiddleware(apiHandler))
	mux.Handle("/api/events", authMiddleware(apiHandler))
	mux.Handle("/api/events/", authMiddleware(apiHandler))
	mux.Handle("/api/taint", authMiddleware(apiHandler))
	mux.Handle("/api/prompts", authMiddleware(apiHandler))
	mux.Handle("/api/prompts/", authMiddleware(apiHandler))
	mux.Handle("/api/settings", authMiddleware(apiHandler))
	mux.Handle("/api/watchlist/", authMiddleware(apiHandler))

	// Static files (no auth) — serve from root so index.html can use
	// relative paths like "style.css" and "app.js".
	staticFS, _ := fs.Sub(web.StaticFiles, "static")
	fileServer := http.FileServer(http.FS(staticFS))
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		fileServer.ServeHTTP(w, r)
	}))

	return mux
}

func matchWatchlistRulesReorderPath(path string) bool {
	// matches /api/watchlist/{section}/{entryId}/rules/reorder
	trimmed := strings.TrimPrefix(path, "/api/watchlist/")
	parts := strings.Split(trimmed, "/")
	return len(parts) == 4 && parts[2] == "rules" && parts[3] == "reorder"
}

func matchWatchlistRulesPath(path string) bool {
	// matches /api/watchlist/{section}/{entryId}/rules
	trimmed := strings.TrimPrefix(path, "/api/watchlist/")
	parts := strings.Split(trimmed, "/")
	return len(parts) == 3 && parts[2] == "rules"
}

func parseWatchlistRulesPath(path string) (section, entryID string) {
	trimmed := strings.TrimPrefix(path, "/api/watchlist/")
	parts := strings.Split(trimmed, "/")
	return parts[0], parts[1]
}

// Hub returns the WebSocket hub.
func (s *Server) Hub() *Hub {
	return s.hub
}

func (s *Server) BroadcastSettings() error {
	payload, err := settingsPayload(s.store, s.handlers.enforcementPaused)
	if err != nil {
		return err
	}
	s.hub.BroadcastTyped("settings_update", payload)
	return nil
}

// RespondToPromptDecision applies a prompt decision through the shared handler
// path so in-process callers match HTTP semantics.
func (s *Server) RespondToPromptDecision(promptID, decision string) error {
	return s.handlers.RespondToPromptDecision(promptID, decision)
}

func (s *Server) AcknowledgeDeniedEvent(eventID string) error {
	return s.handlers.AcknowledgeDeniedEvent(eventID)
}

func (s *Server) SilenceDeniedEvent(eventID string) error {
	return s.handlers.SilenceDeniedEvent(eventID)
}

func (s *Server) AllowDeniedEvent(eventID string) error {
	return s.handlers.AllowDeniedEvent(eventID)
}

// Start starts the HTTP server on 127.0.0.1:port. It blocks until the context
// is cancelled, at which point the server is gracefully shut down.
func (s *Server) Start(ctx context.Context) error {
	addr := fmt.Sprintf("127.0.0.1:%d", s.port)
	srv := &http.Server{Addr: addr, Handler: s.Handler()}

	go func() {
		<-ctx.Done()
		srv.Shutdown(context.Background())
	}()

	err := srv.ListenAndServe()
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}
