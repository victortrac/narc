package api

import (
	"context"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/victortrac/narc/internal/events"
	"github.com/victortrac/narc/internal/review"
	"github.com/victortrac/narc/internal/watchlist"
)

func TestHubBroadcastRequiresAuthMessage(t *testing.T) {
	hub := NewHub()
	ts := newIPv4Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hub.HandleWS(w, r, "secret-token")
	}))
	defer ts.Close()

	wsURL := "ws" + ts.URL[len("http"):]

	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("failed to connect WebSocket: %v", err)
	}
	defer conn.Close()

	if hub.ClientCount() != 0 {
		t.Fatalf("expected unauthenticated client to stay unregistered, got %d clients", hub.ClientCount())
	}

	if err := conn.WriteJSON(map[string]string{
		"type":  "auth",
		"token": "secret-token",
	}); err != nil {
		t.Fatalf("write auth message: %v", err)
	}

	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var ack WSMessage
	if err := conn.ReadJSON(&ack); err != nil {
		t.Fatalf("read auth ack: %v", err)
	}
	if ack.Type != "auth_ok" {
		t.Fatalf("auth ack type = %q, want auth_ok", ack.Type)
	}

	waitForClientCount(t, hub, 1)

	hub.BroadcastTyped("event", map[string]string{"message": "hello"})

	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var msg WSMessage
	if err := conn.ReadJSON(&msg); err != nil {
		t.Fatalf("read broadcast message: %v", err)
	}
	if msg.Type != "event" {
		t.Fatalf("broadcast type = %q, want event", msg.Type)
	}

	payload, ok := msg.Data.(map[string]any)
	if !ok {
		t.Fatalf("broadcast payload type = %T, want map[string]any", msg.Data)
	}
	if payload["message"] != "hello" {
		t.Fatalf("broadcast payload = %#v, want message=hello", payload)
	}
}

func TestHubRejectsInvalidAuthMessage(t *testing.T) {
	hub := NewHub()
	ts := newIPv4Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hub.HandleWS(w, r, "secret-token")
	}))
	defer ts.Close()

	wsURL := "ws" + ts.URL[len("http"):]
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("failed to connect WebSocket: %v", err)
	}
	defer conn.Close()

	if err := conn.WriteJSON(map[string]string{
		"type":  "auth",
		"token": "wrong-token",
	}); err != nil {
		t.Fatalf("write auth message: %v", err)
	}

	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _, err = conn.ReadMessage()
	if err == nil {
		t.Fatal("expected invalid auth to close the WebSocket")
	}
	if !websocket.IsCloseError(err, websocket.ClosePolicyViolation) {
		t.Fatalf("expected policy violation close, got %v", err)
	}

	waitForClientCount(t, hub, 0)
}

func TestServerBroadcastSettingsSendsWatchlistSnapshot(t *testing.T) {
	dir := t.TempDir()
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	if err := store.Save(watchlist.Watchlist{
		Files:   []watchlist.WatchlistEntry{{Path: "/tmp/secret"}},
		Network: []watchlist.WatchlistEntry{{Destination: "github.com:443"}},
	}); err != nil {
		t.Fatalf("Save() error: %v", err)
	}

	eventCh := make(chan events.Event, 10)
	processor := events.NewProcessor(eventCh, time.Minute, 10000)
	silenceStore, err := review.NewStore(filepath.Join(dir, "event-silences.json"))
	if err != nil {
		t.Fatalf("NewStore(silences) error: %v", err)
	}

	srv := NewServer(store, silenceStore, processor, "secret-token", 0, dir, nil, nil, nil, nil, func() bool { return true }, nil)
	ts := newIPv4Server(t, srv.Handler())
	defer ts.Close()

	wsURL := "ws" + ts.URL[len("http"):] + "/api/events/ws"
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("failed to connect WebSocket: %v", err)
	}
	defer conn.Close()

	if err := conn.WriteJSON(map[string]string{
		"type":  "auth",
		"token": "secret-token",
	}); err != nil {
		t.Fatalf("write auth message: %v", err)
	}

	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var ack WSMessage
	if err := conn.ReadJSON(&ack); err != nil {
		t.Fatalf("read auth ack: %v", err)
	}
	if ack.Type != "auth_ok" {
		t.Fatalf("auth ack type = %q, want auth_ok", ack.Type)
	}

	waitForClientCount(t, srv.Hub(), 1)

	if err := srv.BroadcastSettings(); err != nil {
		t.Fatalf("BroadcastSettings() error: %v", err)
	}

	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var msg WSMessage
	if err := conn.ReadJSON(&msg); err != nil {
		t.Fatalf("read broadcast message: %v", err)
	}
	if msg.Type != "settings_update" {
		t.Fatalf("broadcast type = %q, want settings_update", msg.Type)
	}

	payload, ok := msg.Data.(map[string]any)
	if !ok {
		t.Fatalf("broadcast payload type = %T, want map[string]any", msg.Data)
	}
	if _, ok := payload["watchlist"]; !ok {
		t.Fatalf("broadcast payload missing watchlist: %#v", payload)
	}
	if text, ok := payload["watchlist_text"].(string); !ok || text == "" {
		t.Fatalf("broadcast payload missing watchlist_text: %#v", payload)
	}
	if paused, ok := payload["enforcement_paused"].(bool); !ok || !paused {
		t.Fatalf("broadcast payload missing enforcement_paused=true: %#v", payload)
	}
}

func TestHubClientCount(t *testing.T) {
	hub := NewHub()
	if hub.ClientCount() != 0 {
		t.Errorf("expected 0 clients initially, got %d", hub.ClientCount())
	}
}

func waitForClientCount(t *testing.T, hub *Hub, want int) {
	t.Helper()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hub.ClientCount() == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}

	t.Fatalf("client count = %d, want %d", hub.ClientCount(), want)
}

type testHTTPServer struct {
	URL      string
	server   *http.Server
	listener net.Listener
}

func (s *testHTTPServer) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = s.server.Shutdown(ctx)
	_ = s.listener.Close()
}

func newIPv4Server(t *testing.T, handler http.Handler) *testHTTPServer {
	t.Helper()

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}

	srv := &http.Server{Handler: handler}
	go func() {
		if err := srv.Serve(listener); err != nil && err != http.ErrServerClosed {
			t.Errorf("serve test server: %v", err)
		}
	}()

	return &testHTTPServer{
		URL:      "http://" + listener.Addr().String(),
		server:   srv,
		listener: listener,
	}
}
