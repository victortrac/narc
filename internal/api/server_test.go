package api

import (
	"fmt"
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
