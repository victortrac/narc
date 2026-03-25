package api

import (
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{
	CheckOrigin: allowWebSocketOrigin,
}

const wsAuthTimeout = 5 * time.Second

// Hub manages a set of active WebSocket connections and broadcasts messages to them.
type Hub struct {
	mu      sync.Mutex // full Mutex, NOT RWMutex — Broadcast does deletes
	clients map[*websocket.Conn]bool
}

// NewHub creates and returns a new Hub.
func NewHub() *Hub {
	return &Hub{
		clients: make(map[*websocket.Conn]bool),
	}
}

type wsAuthMessage struct {
	Type  string `json:"type"`
	Token string `json:"token"`
}

func allowWebSocketOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}

	originURL, err := url.Parse(origin)
	if err != nil {
		return false
	}

	return strings.EqualFold(originURL.Host, r.Host)
}

func closeWithPolicyViolation(conn *websocket.Conn) {
	_ = conn.WriteControl(
		websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "unauthorized"),
		time.Now().Add(time.Second),
	)
	conn.Close()
}

func authenticateWebSocket(conn *websocket.Conn, validToken string) bool {
	if err := conn.SetReadDeadline(time.Now().Add(wsAuthTimeout)); err != nil {
		log.Printf("websocket auth deadline error: %v", err)
		conn.Close()
		return false
	}

	_, data, err := conn.ReadMessage()
	if err != nil {
		log.Printf("websocket auth read error: %v", err)
		conn.Close()
		return false
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		log.Printf("websocket auth deadline reset error: %v", err)
		conn.Close()
		return false
	}

	var msg wsAuthMessage
	if err := json.Unmarshal(data, &msg); err != nil {
		log.Printf("websocket auth decode error: %v", err)
		closeWithPolicyViolation(conn)
		return false
	}
	if msg.Type != "auth" || msg.Token != validToken {
		closeWithPolicyViolation(conn)
		return false
	}

	return true
}

// HandleWS upgrades the HTTP connection to WebSocket, authenticates the first
// client message, then registers the socket and starts a read pump.
func (h *Hub) HandleWS(w http.ResponseWriter, r *http.Request, validToken string) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("websocket upgrade error: %v", err)
		return
	}

	if !authenticateWebSocket(conn, validToken) {
		return
	}
	if err := conn.WriteJSON(WSMessage{Type: "auth_ok"}); err != nil {
		log.Printf("websocket auth ack error: %v", err)
		conn.Close()
		return
	}

	h.mu.Lock()
	h.clients[conn] = true
	h.mu.Unlock()

	// Read pump: drain incoming messages and remove client on disconnect.
	go func() {
		defer func() {
			h.mu.Lock()
			delete(h.clients, conn)
			h.mu.Unlock()
			conn.Close()
		}()
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				break
			}
		}
	}()
}

// WSMessage is a typed WebSocket message wrapper so the client can
// distinguish between different message types (e.g. "prompt", "event").
type WSMessage struct {
	Type string `json:"type"`
	Data any    `json:"data"`
}

// BroadcastTyped wraps data in a WSMessage and broadcasts it.
func (h *Hub) BroadcastTyped(msgType string, data any) {
	h.Broadcast(WSMessage{Type: msgType, Data: data})
}

// Broadcast sends msg as JSON to every connected client.
// Clients that fail to receive are removed from the hub.
func (h *Hub) Broadcast(msg any) {
	data, err := json.Marshal(msg)
	if err != nil {
		log.Printf("hub broadcast marshal error: %v", err)
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	for conn := range h.clients {
		if err := conn.WriteMessage(websocket.TextMessage, data); err != nil {
			log.Printf("hub broadcast write error, removing client: %v", err)
			delete(h.clients, conn)
			conn.Close()
		}
	}
}

// ClientCount returns the number of currently connected WebSocket clients.
func (h *Hub) ClientCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.clients)
}
