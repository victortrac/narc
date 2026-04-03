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
			req := httptest.NewRequest(tc.method, tc.path, nil)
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

	req := httptest.NewRequest(http.MethodGet, "/app.js", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("Cache-Control = %q, want no-store", w.Header().Get("Cache-Control"))
	}
}

func TestWebSocketRejectsUnexpectedOrigin(t *testing.T) {
	srv := setupTestServer(t)
	ts := newIPv4Server(t, srv.Handler())
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/events/ws"
	header := http.Header{}
	header.Set("Origin", "https://evil.example")

	conn, resp, err := websocket.DefaultDialer.Dial(wsURL, header)
	if err == nil {
		conn.Close()
		t.Fatal("expected websocket dial to fail for unexpected origin")
	}
	if resp == nil {
		t.Fatalf("expected HTTP response for failed websocket dial, got nil (err=%v)", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unexpected status code: got %d, want %d", resp.StatusCode, http.StatusForbidden)
	}
}
