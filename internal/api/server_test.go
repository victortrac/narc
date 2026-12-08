package api

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/victortrac/narc/internal/events"
	"github.com/victortrac/narc/internal/review"
	"github.com/victortrac/narc/internal/watchlist"
)

func TestNewServer(t *testing.T) {
	dir := t.TempDir()
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("failed to create store: %v", err)
	}
	eventCh := make(chan events.Event, 10)
	processor := events.NewProcessor(eventCh, time.Minute, 10000)
	silenceStore, err := review.NewStore(fmt.Sprintf("%s/event-silences.json", dir))
	if err != nil {
		t.Fatalf("failed to create silence store: %v", err)
	}

	srv := NewServer(store, silenceStore, processor, "mytoken", 8080, dir, nil, nil, nil, nil, nil, nil)
	if srv == nil {
		t.Fatal("expected non-nil server")
	}
}

func TestServerHub(t *testing.T) {
	dir := t.TempDir()
	store, _ := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	eventCh := make(chan events.Event, 10)
	processor := events.NewProcessor(eventCh, time.Minute, 10000)
	silenceStore, err := review.NewStore(fmt.Sprintf("%s/event-silences.json", dir))
	if err != nil {
		t.Fatalf("failed to create silence store: %v", err)
	}

	srv := NewServer(store, silenceStore, processor, "tok", 0, dir, nil, nil, nil, nil, nil, nil)
	hub := srv.Hub()
	if hub == nil {
		t.Fatal("expected non-nil hub")
	}
	if hub.ClientCount() != 0 {
		t.Errorf("expected 0 clients, got %d", hub.ClientCount())
	}
}

func TestServerHandlerRoutes(t *testing.T) {
	srv := setupTestServer(t)
	handler := srv.Handler()

	tests := []struct {
		method string
		path   string
		status int
	}{
		{http.MethodGet, "/api/health", http.StatusOK},
		{http.MethodGet, "/api/muted-alerts", http.StatusOK},
		{http.MethodGet, "/api/events", http.StatusOK},
		{http.MethodGet, "/api/prompts", http.StatusOK},
		{http.MethodGet, "/api/taint", http.StatusOK},
		{http.MethodGet, "/api/settings", http.StatusOK},
		{http.MethodPost, "/api/events/event-id/block", http.StatusNotFound},
	}

	for _, tc := range tests {
		t.Run(fmt.Sprintf("%s %s", tc.method, tc.path), func(t *testing.T) {
			req := newTestRequest(tc.method, tc.path, nil)
			req.Header.Set("Authorization", authHeader())
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code != tc.status {
				t.Errorf("expected %d, got %d", tc.status, w.Code)
			}
		})
	}
}

func TestStaticAssetsDisableCaching(t *testing.T) {
	srv := setupTestServer(t)
	handler := srv.Handler()

	req := newTestRequest(http.MethodGet, "/app.js", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("Cache-Control = %q, want no-store", w.Header().Get("Cache-Control"))
	}
}

func TestSecurityHeadersOnStaticAndAPIResponses(t *testing.T) {
	srv := setupTestServer(t)
	handler := srv.Handler()

	paths := []string{"/", "/app.js", "/api/events"}
	for _, p := range paths {
		t.Run(p, func(t *testing.T) {
			req := newTestRequest(http.MethodGet, p, nil)
			req.Header.Set("Authorization", authHeader())
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)

			if w.Code != http.StatusOK {
				t.Fatalf("GET %s status = %d, want 200", p, w.Code)
			}
			if got := w.Header().Get("Content-Security-Policy"); got != contentSecurityPolicy {
				t.Errorf("CSP = %q, want %q", got, contentSecurityPolicy)
			}
			if got := w.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
			}
			if got := w.Header().Get("X-Frame-Options"); got != "DENY" {
				t.Errorf("X-Frame-Options = %q, want DENY", got)
			}
		})
	}
}

func TestLoopbackHostValidationMiddleware(t *testing.T) {
	srv := setupTestServer(t)
	handler := srv.Handler()

	allowedHosts := []string{
		"127.0.0.1",
		"127.0.0.1:8844",
		"localhost",
		"localhost:8844",
		"LOCALHOST:8844",
		"[::1]",
		"[::1]:8844",
	}
	for _, host := range allowedHosts {
		t.Run("allow_"+host, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://"+host+"/api/events", nil)
			req.Host = host
			req.Header.Set("Authorization", authHeader())
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("Host %q: status = %d, want 200", host, w.Code)
			}
		})
	}

	rejectedHosts := []string{
		"example.com",
		"evil.example:8844",
		"127.0.0.1.evil.com",
		"localhost.evil.com:8844",
		"192.168.1.10:8844",
		"127.0.0.1:abc",
		"127.0.0.1:0",
		"",
	}
	for _, host := range rejectedHosts {
		t.Run("reject_"+host, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/events", nil)
			req.Host = host
			req.Header.Set("Authorization", authHeader())
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code != http.StatusForbidden {
				t.Fatalf("Host %q: status = %d, want 403", host, w.Code)
			}
		})
	}
}

func TestHTTPServerTimeoutsConfigured(t *testing.T) {
	srv := setupTestServer(t)
	httpSrv := srv.newHTTPServer()

	if httpSrv.ReadHeaderTimeout != 5*time.Second {
		t.Errorf("ReadHeaderTimeout = %v, want 5s", httpSrv.ReadHeaderTimeout)
	}
	if httpSrv.ReadTimeout != 15*time.Second {
		t.Errorf("ReadTimeout = %v, want 15s", httpSrv.ReadTimeout)
	}
	if httpSrv.WriteTimeout != 30*time.Second {
		t.Errorf("WriteTimeout = %v, want 30s", httpSrv.WriteTimeout)
	}
	if httpSrv.IdleTimeout != 60*time.Second {
		t.Errorf("IdleTimeout = %v, want 60s", httpSrv.IdleTimeout)
	}
}

func TestMalformedDeleteWatchlistReturns400(t *testing.T) {
	srv := setupTestServer(t)
	handler := srv.Handler()

	for _, path := range []string{
		"/api/watchlist/files",
		"/api/watchlist/files/",
		"/api/watchlist/",
	} {
		t.Run(path, func(t *testing.T) {
			req := newTestRequest(http.MethodDelete, path, nil)
			req.Header.Set("Authorization", authHeader())
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("DELETE %s status = %d, want 400 (body=%q)", path, w.Code, w.Body.String())
			}
		})
	}
}

func TestWebSocketRejectsUnexpectedOrigin(t *testing.T) {
	srv := setupTestServer(t)
	ts := newIPv4Server(t, srv.Handler())
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/events/ws"
	for _, origin := range []string{
		"https://evil.example",
		"http://127.0.0.1:9",
		"file://127.0.0.1",
		"javascript://127.0.0.1",
	} {
		t.Run(origin, func(t *testing.T) {
			header := http.Header{}
			header.Set("Origin", origin)

			conn, resp, err := websocket.DefaultDialer.Dial(wsURL, header)
			if err == nil {
				conn.Close()
				t.Fatalf("expected websocket dial to fail for origin %q", origin)
			}
			if resp == nil {
				t.Fatalf("expected HTTP response for failed websocket dial, got nil (err=%v)", err)
			}
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("unexpected status code for origin %q: got %d, want %d", origin, resp.StatusCode, http.StatusForbidden)
			}
		})
	}
}

func TestHealthEndpoint(t *testing.T) {
	srv := setupTestServer(t)
	handler := srv.Handler()

	// Unauthenticated request should be rejected.
	reqUnauth := newTestRequest(http.MethodGet, "/api/health", nil)
	wUnauth := httptest.NewRecorder()
	handler.ServeHTTP(wUnauth, reqUnauth)
	if wUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/health status = %d, want 401", wUnauth.Code)
	}

	req := newTestRequest(http.MethodGet, "/api/health", nil)
	req.Header.Set("Authorization", authHeader())
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/health status = %d, want 200", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal health body: %v", err)
	}
	if body["status"] != "ok" {
		t.Fatalf("health status = %q, want ok", body["status"])
	}
}

func TestGzipMiddleware(t *testing.T) {
	srv := setupTestServer(t)
	for i := 0; i < 30; i++ {
		srv.processor.RecordEvent(events.Event{
			ID:         fmt.Sprintf("evt-%d", i),
			Type:       events.FileAccess,
			Executable: "/usr/bin/cat",
			FilePath:   fmt.Sprintf("/home/user/.ssh/id_rsa_%d", i),
			Decision:   "denied",
		})
	}
	handler := srv.Handler()

	t.Run("compresses large static asset and preserves no-store", func(t *testing.T) {
		req := newTestRequest(http.MethodGet, "/app.js", nil)
		req.Header.Set("Accept-Encoding", "gzip, deflate")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", w.Code)
		}
		if got := w.Header().Get("Content-Encoding"); got != "gzip" {
			t.Fatalf("Content-Encoding = %q, want gzip", got)
		}
		if !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
			t.Fatalf("Cache-Control = %q, want no-store", w.Header().Get("Cache-Control"))
		}
		if !strings.Contains(w.Header().Get("Vary"), "Accept-Encoding") {
			t.Fatalf("Vary = %q, want Accept-Encoding", w.Header().Get("Vary"))
		}
		gr, err := gzip.NewReader(bytes.NewReader(w.Body.Bytes()))
		if err != nil {
			t.Fatalf("gzip.NewReader error: %v", err)
		}
		defer gr.Close()
		decompressed, err := io.ReadAll(gr)
		if err != nil {
			t.Fatalf("gzip read error: %v", err)
		}
		if len(decompressed) <= gzipMinSize {
			t.Fatalf("expected decompressed app.js > %d bytes, got %d", gzipMinSize, len(decompressed))
		}
	})

	t.Run("compresses large JSON response", func(t *testing.T) {
		req := newTestRequest(http.MethodGet, "/api/events", nil)
		req.Header.Set("Authorization", authHeader())
		req.Header.Set("Accept-Encoding", "gzip")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", w.Code)
		}
		if got := w.Header().Get("Content-Encoding"); got != "gzip" {
			t.Fatalf("Content-Encoding = %q, want gzip", got)
		}
		gr, err := gzip.NewReader(bytes.NewReader(w.Body.Bytes()))
		if err != nil {
			t.Fatalf("gzip.NewReader error: %v", err)
		}
		defer gr.Close()
		var evts []events.Event
		if err := json.NewDecoder(gr).Decode(&evts); err != nil {
			t.Fatalf("decode gzipped events: %v", err)
		}
		if len(evts) != 30 {
			t.Fatalf("decoded %d events, want 30", len(evts))
		}
	})

	t.Run("skips gzip for small responses", func(t *testing.T) {
		req := newTestRequest(http.MethodGet, "/api/health", nil)
		req.Header.Set("Authorization", authHeader())
		req.Header.Set("Accept-Encoding", "gzip")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", w.Code)
		}
		if got := w.Header().Get("Content-Encoding"); got != "" {
			t.Fatalf("Content-Encoding = %q, want empty for small response", got)
		}
	})

	t.Run("skips gzip when q=0", func(t *testing.T) {
		req := newTestRequest(http.MethodGet, "/app.js", nil)
		req.Header.Set("Accept-Encoding", "gzip;q=0")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", w.Code)
		}
		if got := w.Header().Get("Content-Encoding"); got != "" {
			t.Fatalf("Content-Encoding = %q, want empty when gzip;q=0", got)
		}
	})
}

func TestWatchlistRulesPathParsing(t *testing.T) {
	if sec, id, ok := parseWatchlistRulesPath("/api/watchlist/files/e1/rules"); !ok || sec != "files" || id != "e1" {
		t.Fatalf("parseWatchlistRulesPath valid = (%q, %q, %v), want (files, e1, true)", sec, id, ok)
	}
	if _, _, ok := parseWatchlistRulesPath("/api/watchlist/files/e1/extra/rules"); ok {
		t.Fatal("expected extra segment to fail parseWatchlistRulesPath")
	}
	if _, _, ok := parseWatchlistRulesPath("/api/watchlist/rules"); ok {
		t.Fatal("expected short path to fail parseWatchlistRulesPath")
	}
	if sec, id, ok := parseWatchlistRulesReorderPath("/api/watchlist/network/n1/rules/reorder"); !ok || sec != "network" || id != "n1" {
		t.Fatalf("parseWatchlistRulesReorderPath valid = (%q, %q, %v), want (network, n1, true)", sec, id, ok)
	}
	if _, _, ok := parseWatchlistRulesReorderPath("/api/watchlist/network/n1/extra/rules/reorder"); ok {
		t.Fatal("expected extra segment to fail parseWatchlistRulesReorderPath")
	}
}

func TestUpdateSettingsCoalescesBroadcastWhenBothFieldsChange(t *testing.T) {
	var paused bool
	var srv *Server
	srv, _ = setupTestServerWithHooks(t, nil, nil, nil, nil, func() bool { return paused }, func(next bool) error {
		paused = next
		return srv.BroadcastSettings()
	})
	ts := newIPv4Server(t, srv.Handler())
	defer ts.Close()

	wsURL := "ws" + ts.URL[len("http"):] + "/api/events/ws"
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial WebSocket: %v", err)
	}
	defer conn.Close()

	if err := conn.WriteJSON(map[string]string{"type": "auth", "token": srv.token}); err != nil {
		t.Fatalf("write auth: %v", err)
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var ack WSMessage
	if err := conn.ReadJSON(&ack); err != nil || ack.Type != "auth_ok" {
		t.Fatalf("auth ack failed: %v %+v", err, ack)
	}
	waitForClientCount(t, srv.Hub(), 1)

	bodyJSON, _ := json.Marshal(map[string]any{
		"watchlist_text":     "files:\n  - path: \"/tmp/coalesced\"\n",
		"enforcement_paused": true,
	})
	req := newTestRequest(http.MethodPut, "/api/settings", bytes.NewReader(bodyJSON))
	req.Header.Set("Authorization", authHeader())
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings status = %d, want 200: %s", w.Code, w.Body.String())
	}

	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var msg WSMessage
	if err := conn.ReadJSON(&msg); err != nil {
		t.Fatalf("read first settings_update: %v", err)
	}
	if msg.Type != "settings_update" {
		t.Fatalf("msg.Type = %q, want settings_update", msg.Type)
	}
	payload, ok := msg.Data.(map[string]any)
	if !ok {
		t.Fatalf("payload type = %T, want map[string]any", msg.Data)
	}
	if gotPaused, _ := payload["enforcement_paused"].(bool); !gotPaused {
		t.Fatalf("enforcement_paused = %v, want true", payload["enforcement_paused"])
	}

	// Verify no second duplicate settings_update arrives.
	conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	var dup WSMessage
	if err := conn.ReadJSON(&dup); err == nil {
		t.Fatalf("unexpected duplicate WS broadcast: %+v", dup)
	}
}
