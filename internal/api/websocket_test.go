package api

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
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

type countingMarshaler struct {
	calls atomic.Int64
}

func (c *countingMarshaler) MarshalJSON() ([]byte, error) {
	c.calls.Add(1)
	return []byte(`{"ok":true}`), nil
}

func TestHubBroadcastSkipsMarshalWhenNoClients(t *testing.T) {
	hub := NewHub()
	payload := &countingMarshaler{}
	hub.Broadcast(payload)
	hub.BroadcastTyped("event", payload)

	if got := payload.calls.Load(); got != 0 {
		t.Fatalf("MarshalJSON called %d times with 0 connected clients, want 0", got)
	}
}

func TestHubBroadcastEvictsStalledClientAfterWriteDeadline(t *testing.T) {
	prevTimeout := wsWriteTimeout
	wsWriteTimeout = 50 * time.Millisecond
	defer func() { wsWriteTimeout = prevTimeout }()

	hub := NewHub()
	ts := newIPv4Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hub.HandleWS(w, r, "secret-token")
	}))
	defer ts.Close()

	var rawConn net.Conn
	dialer := websocket.Dialer{
		NetDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err == nil {
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.SetReadBuffer(1024)
				}
				rawConn = c
			}
			return c, err
		},
	}

	wsURL := "ws" + ts.URL[len("http"):]
	conn, _, err := dialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial WebSocket: %v", err)
	}
	defer conn.Close()

	if err := conn.WriteJSON(map[string]string{"type": "auth", "token": "secret-token"}); err != nil {
		t.Fatalf("write auth: %v", err)
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var ack WSMessage
	if err := conn.ReadJSON(&ack); err != nil {
		t.Fatalf("read auth ack: %v", err)
	}
	waitForClientCount(t, hub, 1)
	_ = rawConn

	// Send large payloads without reading from the client so the TCP buffer fills
	// and WriteMessage hits wsWriteTimeout rather than blocking indefinitely.
	largePayload := strings.Repeat("x", 512*1024)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 64 && hub.ClientCount() > 0; i++ {
			hub.BroadcastTyped("event", largePayload)
		}
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Broadcast blocked on stalled client instead of hitting write deadline")
	}

	waitForClientCount(t, hub, 0)
}

func TestHubRejectsOversizedUnauthenticatedMessage(t *testing.T) {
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

	// Send a frame larger than wsMaxReadBytes (4096) before authenticating.
	oversized := `{"type":"auth","token":"` + strings.Repeat("a", wsMaxReadBytes+512) + `"}`
	_ = conn.WriteMessage(websocket.TextMessage, []byte(oversized))

	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := conn.ReadMessage(); err == nil {
		t.Fatal("expected server to close connection on oversized unauthenticated frame")
	}
	waitForClientCount(t, hub, 0)
}

func TestAllowWebSocketOriginValidation(t *testing.T) {
	tests := []struct {
		name   string
		host   string
		origin string
		want   bool
	}{
		{"empty_origin_loopback_host", "127.0.0.1:8844", "", true},
		{"matching_ipv4_http", "127.0.0.1:8844", "http://127.0.0.1:8844", true},
		{"matching_ipv4_https", "127.0.0.1:8844", "https://127.0.0.1:8844", true},
		{"matching_localhost", "localhost:8844", "http://localhost:8844", true},
		{"matching_ipv6", "[::1]:8844", "http://[::1]:8844", true},
		{"dns_rebinding_same_host_rejected", "evil.example:8844", "http://evil.example:8844", false},
		{"dns_rebinding_empty_origin_rejected", "evil.example:8844", "", false},
		{"cross_port_loopback_rejected", "127.0.0.1:8844", "http://127.0.0.1:9999", false},
		{"file_scheme_rejected", "127.0.0.1:8844", "file://127.0.0.1:8844", false},
		{"javascript_scheme_rejected", "127.0.0.1:8844", "javascript://127.0.0.1:8844", false},
		{"evil_origin_rejected", "127.0.0.1:8844", "http://evil.example", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8844/api/events/ws", nil)
			req.Host = tc.host
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if got := allowWebSocketOrigin(req); got != tc.want {
				t.Fatalf("allowWebSocketOrigin(host=%q, origin=%q) = %v, want %v", tc.host, tc.origin, got, tc.want)
			}
		})
	}
}

func TestHubBroadcastNonBlockingWithSlowClient(t *testing.T) {
	prevTimeout := wsWriteTimeout
	wsWriteTimeout = 100 * time.Millisecond
	defer func() { wsWriteTimeout = prevTimeout }()

	hub := NewHub()
	ts := newIPv4Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hub.HandleWS(w, r, "secret-token")
	}))
	defer ts.Close()
	wsURL := "ws" + ts.URL[len("http"):]

	dialAuth := func(smallBuf bool) *websocket.Conn {
		t.Helper()
		dialer := websocket.Dialer{}
		if smallBuf {
			dialer.NetDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
				if err == nil {
					if tc, ok := c.(*net.TCPConn); ok {
						_ = tc.SetReadBuffer(1024)
					}
				}
				return c, err
			}
		}
		c, _, err := dialer.Dial(wsURL, nil)
		if err != nil {
			t.Fatalf("dial WebSocket: %v", err)
		}
		if err := c.WriteJSON(map[string]string{"type": "auth", "token": "secret-token"}); err != nil {
			t.Fatalf("write auth: %v", err)
		}
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		var ack WSMessage
		if err := c.ReadJSON(&ack); err != nil || ack.Type != "auth_ok" {
			t.Fatalf("auth ack failed: %v %+v", err, ack)
		}
		return c
	}

	slowConn := dialAuth(true)
	defer slowConn.Close()
	healthyConn := dialAuth(false)
	defer healthyConn.Close()

	waitForClientCount(t, hub, 2)

	// Drain healthyConn in background while flooding messages so slowConn's send buffer overflows.
	healthyGot := make(chan int, 1)
	const totalMsgs = wsSendBufferSize + 40
	go func() {
		count := 0
		for i := 0; i < totalMsgs; i++ {
			healthyConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			var msg WSMessage
			if err := healthyConn.ReadJSON(&msg); err != nil {
				break
			}
			count++
		}
		healthyGot <- count
	}()

	payload := strings.Repeat("z", 64*1024)
	start := time.Now()
	for i := 0; i < totalMsgs; i++ {
		hub.BroadcastTyped("event", payload)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Broadcast took %v, expected non-blocking enqueue", elapsed)
	}

	gotCount := <-healthyGot
	if gotCount == 0 {
		t.Fatal("expected healthy client to receive broadcasts")
	}

	// Slow client should be evicted while healthy client remains connected.
	waitForClientCount(t, hub, 1)
}

func TestHubPingPongKeepaliveEvictsUnresponsiveClient(t *testing.T) {
	prevPing := wsPingInterval
	prevPong := wsPongWait
	wsPingInterval = 40 * time.Millisecond
	wsPongWait = 120 * time.Millisecond
	defer func() {
		wsPingInterval = prevPing
		wsPongWait = prevPong
	}()

	hub := NewHub()
	ts := newIPv4Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hub.HandleWS(w, r, "secret-token")
	}))
	defer ts.Close()

	wsURL := "ws" + ts.URL[len("http"):]
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial WebSocket: %v", err)
	}
	defer conn.Close()

	if err := conn.WriteJSON(map[string]string{"type": "auth", "token": "secret-token"}); err != nil {
		t.Fatalf("write auth: %v", err)
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var ack WSMessage
	if err := conn.ReadJSON(&ack); err != nil || ack.Type != "auth_ok" {
		t.Fatalf("auth ack failed: %v %+v", err, ack)
	}
	waitForClientCount(t, hub, 1)

	// Stop reading on the client so it never replies with Pong frames.
	// The server's pong deadline should evict it automatically.
	waitForClientCount(t, hub, 0)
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
