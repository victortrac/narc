package api

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/victortrac/narc/internal/auth"
	"github.com/victortrac/narc/internal/events"
	"github.com/victortrac/narc/internal/review"
	"github.com/victortrac/narc/internal/watchlist"
	"github.com/victortrac/narc/web"
)

const (
	contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; img-src 'self' data:; frame-ancestors 'none'"

	serverReadHeaderTimeout = 5 * time.Second
	serverReadTimeout       = 15 * time.Second
	serverWriteTimeout      = 30 * time.Second
	serverIdleTimeout       = 60 * time.Second
	serverShutdownTimeout   = 5 * time.Second

	gzipMinSize = 1024
)

var gzipWriterPool = sync.Pool{
	New: func() any {
		return gzip.NewWriter(io.Discard)
	},
}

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
	var handlers *Handlers
	originalWatchlistUpdate := onWatchlistUpdate
	onWatchlistUpdate = func(w watchlist.Watchlist) error {
		if originalWatchlistUpdate != nil {
			if err := originalWatchlistUpdate(w); err != nil {
				return err
			}
		}
		if handlers != nil && handlers.suppressWatchlistBroadcast.Load() {
			return nil
		}
		if hub.ClientCount() == 0 {
			return nil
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
	handlers = NewHandlers(store, silenceStore, processor, configDir, onRuleApply, onWatchlistUpdate, onTaintSnapshot, onEventUpdated, enforcementPaused, onEnforcementUpdate)
	handlers.broadcastSettings = func(snapshot settingsSnapshot) {
		if hub.ClientCount() == 0 {
			return
		}
		hub.BroadcastTyped("settings_update", snapshot)
	}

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

	wl, watchlistText, err := store.Snapshot()
	if err != nil {
		return settingsSnapshot{}, err
	}

	return settingsSnapshot{
		Watchlist:         wl,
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
		case path == "/api/health" && method == http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok"}`))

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

		case strings.HasPrefix(path, "/api/events/") && strings.HasSuffix(path, "/trust") && method == http.MethodPost:
			s.handlers.TrustEvent(w, r)

		case path == "/api/taint" && method == http.MethodGet:
			s.handlers.ListTaint(w, r)

		case strings.HasPrefix(path, "/api/taint/processes/") && method == http.MethodDelete:
			s.handlers.UntaintProcess(w, r)

		case path == "/api/taint/files" && method == http.MethodDelete:
			s.handlers.RemoveDerivedFile(w, r)

		case path == "/api/taint/clear" && method == http.MethodPost:
			s.handlers.ClearTaint(w, r)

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
		// Entry + rules (must come after /rules/ routes)
		case strings.HasPrefix(path, "/api/watchlist/"):
			switch method {
			case http.MethodPut:
				if section, entryID, ok := parseWatchlistRulesReorderPath(path); ok {
					s.handlers.ReorderRules(w, r, section, entryID)
					return
				}
				http.NotFound(w, r)
			case http.MethodPost:
				if section, entryID, ok := parseWatchlistRulesPath(path); ok {
					s.handlers.AddRule(w, r, section, entryID)
					return
				}
				section := strings.TrimPrefix(path, "/api/watchlist/")
				s.handlers.AddWatchlistEntry(w, r, section)
			case http.MethodDelete:
				section, entryID, ok := strings.Cut(strings.TrimPrefix(path, "/api/watchlist/"), "/")
				if !ok || strings.TrimSpace(section) == "" || strings.TrimSpace(entryID) == "" {
					http.Error(w, "invalid watchlist entry path", http.StatusBadRequest)
					return
				}
				s.handlers.RemoveWatchlistEntry(w, r, section, entryID)
			default:
				http.NotFound(w, r)
			}

		default:
			http.NotFound(w, r)
		}
	})

	authedAPI := authMiddleware(apiHandler)
	mux.Handle("/api/health", authedAPI)
	mux.Handle("/api/muted-alerts", authedAPI)
	mux.Handle("/api/events", authedAPI)
	mux.Handle("/api/events/", authedAPI)
	mux.Handle("/api/taint", authedAPI)
	mux.Handle("/api/taint/", authedAPI)
	mux.Handle("/api/prompts", authedAPI)
	mux.Handle("/api/prompts/", authedAPI)
	mux.Handle("/api/settings", authedAPI)
	mux.Handle("/api/watchlist/", authedAPI)

	// Static files (no auth) — serve from root so index.html can use
	// relative paths like "style.css" and "app.js".
	staticFS, _ := fs.Sub(web.StaticFiles, "static")
	fileServer := http.FileServer(http.FS(staticFS))
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		fileServer.ServeHTTP(w, r)
	}))

	return securityHeadersMiddleware(loopbackHostMiddleware(gzipMiddleware(mux)))
}

func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

func loopbackHostMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isLoopbackHost(r.Host) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type gzipResponseWriter struct {
	http.ResponseWriter
	buf         []byte
	gz          *gzip.Writer
	statusCode  int
	wroteHeader bool
	decided     bool
	compressing bool
}

func (w *gzipResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.statusCode = code
	w.wroteHeader = true
	if code == http.StatusNoContent || code == http.StatusNotModified || (code >= 100 && code < 200) {
		w.decided = true
		w.ResponseWriter.WriteHeader(code)
	}
}

func (w *gzipResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.statusCode = http.StatusOK
		w.wroteHeader = true
	}
	if w.decided {
		if w.compressing {
			return w.gz.Write(p)
		}
		return w.ResponseWriter.Write(p)
	}
	if w.Header().Get("Content-Encoding") != "" {
		w.decided = true
		w.ResponseWriter.WriteHeader(w.statusCode)
		if len(w.buf) > 0 {
			if _, err := w.ResponseWriter.Write(w.buf); err != nil {
				w.buf = nil
				return 0, err
			}
			w.buf = nil
		}
		return w.ResponseWriter.Write(p)
	}

	w.buf = append(w.buf, p...)
	if len(w.buf) <= gzipMinSize {
		return len(p), nil
	}

	ct := w.Header().Get("Content-Type")
	if ct == "" {
		ct = http.DetectContentType(w.buf)
		w.Header().Set("Content-Type", ct)
	}
	w.decided = true
	if !isCompressibleContentType(ct) {
		w.ResponseWriter.WriteHeader(w.statusCode)
		_, err := w.ResponseWriter.Write(w.buf)
		w.buf = nil
		if err != nil {
			return 0, err
		}
		return len(p), nil
	}

	w.compressing = true
	w.Header().Del("Content-Length")
	w.Header().Set("Content-Encoding", "gzip")
	addVaryHeader(w.Header(), "Accept-Encoding")
	w.ResponseWriter.WriteHeader(w.statusCode)

	gz := gzipWriterPool.Get().(*gzip.Writer)
	gz.Reset(w.ResponseWriter)
	w.gz = gz

	_, err := w.gz.Write(w.buf)
	w.buf = nil
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *gzipResponseWriter) Flush() {
	if w.compressing && w.gz != nil {
		_ = w.gz.Flush()
	}
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *gzipResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *gzipResponseWriter) close() {
	if w.compressing && w.gz != nil {
		_ = w.gz.Close()
		w.gz.Reset(io.Discard)
		gzipWriterPool.Put(w.gz)
		w.gz = nil
		return
	}
	if !w.decided && (w.wroteHeader || len(w.buf) > 0) {
		if !w.wroteHeader {
			w.statusCode = http.StatusOK
		}
		w.ResponseWriter.WriteHeader(w.statusCode)
		if len(w.buf) > 0 {
			_, _ = w.ResponseWriter.Write(w.buf)
			w.buf = nil
		}
	}
}

func gzipMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead ||
			r.URL.Path == "/api/events/ws" ||
			strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
			r.Header.Get("Range") != "" ||
			!acceptsGzip(r) {
			next.ServeHTTP(w, r)
			return
		}
		grw := &gzipResponseWriter{ResponseWriter: w}
		defer grw.close()
		next.ServeHTTP(grw, r)
	})
}

func acceptsGzip(r *http.Request) bool {
	ae := r.Header.Get("Accept-Encoding")
	if ae == "" {
		return false
	}
	for part := range strings.SplitSeq(ae, ",") {
		coding, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if !strings.EqualFold(strings.TrimSpace(coding), "gzip") {
			continue
		}
		q := 1.0
		for param := range strings.SplitSeq(params, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(param), "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
				if parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
					q = parsed
				}
			}
		}
		return q > 0
	}
	return false
}

func isCompressibleContentType(ct string) bool {
	mediaType, _, _ := strings.Cut(ct, ";")
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	return mediaType == "application/json" ||
		mediaType == "application/javascript" ||
		mediaType == "image/svg+xml" ||
		strings.HasPrefix(mediaType, "text/")
}

func addVaryHeader(h http.Header, value string) {
	for _, existing := range h.Values("Vary") {
		for token := range strings.SplitSeq(existing, ",") {
			if strings.EqualFold(strings.TrimSpace(token), value) {
				return
			}
		}
	}
	h.Add("Vary", value)
}

func parseWatchlistRulesReorderPath(path string) (section, entryID string, ok bool) {
	// matches /api/watchlist/{section}/{entryId}/rules/reorder
	trimmed, hasPrefix := strings.CutPrefix(path, "/api/watchlist/")
	if !hasPrefix {
		return "", "", false
	}
	rest, hasSuffix := strings.CutSuffix(trimmed, "/rules/reorder")
	if !hasSuffix {
		return "", "", false
	}
	section, entryID, ok = strings.Cut(rest, "/")
	if !ok || strings.Contains(entryID, "/") {
		return "", "", false
	}
	return section, entryID, true
}

func parseWatchlistRulesPath(path string) (section, entryID string, ok bool) {
	// matches /api/watchlist/{section}/{entryId}/rules
	trimmed, hasPrefix := strings.CutPrefix(path, "/api/watchlist/")
	if !hasPrefix {
		return "", "", false
	}
	rest, hasSuffix := strings.CutSuffix(trimmed, "/rules")
	if !hasSuffix {
		return "", "", false
	}
	section, entryID, ok = strings.Cut(rest, "/")
	if !ok || strings.Contains(entryID, "/") {
		return "", "", false
	}
	return section, entryID, true
}

// Hub returns the WebSocket hub.
func (s *Server) Hub() *Hub {
	return s.hub
}

// HasWSClients reports whether at least one WebSocket client is currently connected.
func (s *Server) HasWSClients() bool {
	return s != nil && s.hub != nil && s.hub.ClientCount() > 0
}

// SetTaintActions configures callbacks for live taint management endpoints.
func (s *Server) SetTaintActions(untaintProcess func(pid uint32) (bool, error), removeDerivedFile func(path string) (bool, error), clearTaint func() error) {
	if s == nil || s.handlers == nil {
		return
	}
	s.handlers.SetTaintActions(untaintProcess, removeDerivedFile, clearTaint)
}

func (s *Server) BroadcastSettings() error {
	if s.handlers != nil {
		s.handlers.settingsBroadcasts.Add(1)
	}
	if s.hub.ClientCount() == 0 {
		return nil
	}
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

func (s *Server) newHTTPServer() *http.Server {
	addr := fmt.Sprintf("127.0.0.1:%d", s.port)
	return &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: serverReadHeaderTimeout,
		ReadTimeout:       serverReadTimeout,
		WriteTimeout:      serverWriteTimeout,
		IdleTimeout:       serverIdleTimeout,
	}
}

// Start starts the HTTP server on 127.0.0.1:port. It blocks until the context
// is cancelled, at which point the server is gracefully shut down.
func (s *Server) Start(ctx context.Context) error {
	srv := s.newHTTPServer()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), serverShutdownTimeout)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	err := srv.ListenAndServe()
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}
