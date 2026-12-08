package api

import (
	"crypto/subtle"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{
	CheckOrigin:     allowWebSocketOrigin,
	WriteBufferPool: &sync.Pool{},
}

const (
	wsAuthTimeout      = 5 * time.Second
	wsMaxReadBytes     = 4096
	wsSendBufferSize   = 64
	defaultWSPingEvery = 30 * time.Second
	defaultWSPongWait  = 45 * time.Second
)

var (
	wsWriteTimeout = 2 * time.Second
	wsPingInterval = defaultWSPingEvery
	wsPongWait     = defaultWSPongWait
)

type wsClient struct {
	conn         *websocket.Conn
	send         chan []byte
	done         chan struct{}
	closeOnce    sync.Once
	writeTimeout time.Duration
	pingInterval time.Duration
	pongWait     time.Duration
}

func (c *wsClient) close() {
	c.closeOnce.Do(func() {
		close(c.done)
		_ = c.conn.Close()
	})
}

// Hub manages a set of active WebSocket connections and broadcasts messages to them.
type Hub struct {
	mu          sync.Mutex
	clients     map[*wsClient]struct{}
	clientCount atomic.Int64
}

// NewHub creates and returns a new Hub.
func NewHub() *Hub {
	return &Hub{
		clients: make(map[*wsClient]struct{}),
	}
}

type wsAuthMessage struct {
	Type  string `json:"type"`
	Token string `json:"token"`
}

// parseLoopbackHostPort validates that hostport refers to an explicit loopback
// host (127.0.0.1, localhost, or ::1 / [::1]) with an optional valid port.
func parseLoopbackHostPort(hostport string) (host string, port string, ok bool) {
	hostport = strings.TrimSpace(hostport)
	if hostport == "" {
		return "", "", false
	}

	if strings.HasPrefix(hostport, "[") {
		if strings.HasSuffix(hostport, "]") {
			inner := hostport[1 : len(hostport)-1]
			ip := net.ParseIP(inner)
			if ip == nil || ip.To4() != nil || !ip.Equal(net.IPv6loopback) {
				return "", "", false
			}
			return ip.String(), "", true
		}
		h, p, err := net.SplitHostPort(hostport)
		if err != nil {
			return "", "", false
		}
		if !isValidPort(p) {
			return "", "", false
		}
		ip := net.ParseIP(h)
		if ip == nil || ip.To4() != nil || !ip.Equal(net.IPv6loopback) {
			return "", "", false
		}
		return ip.String(), p, true
	}

	if strings.Contains(hostport, ":") {
		if h, p, err := net.SplitHostPort(hostport); err == nil {
			if !isValidPort(p) {
				return "", "", false
			}
			if h == "127.0.0.1" {
				return "127.0.0.1", p, true
			}
			if strings.EqualFold(h, "localhost") {
				return "localhost", p, true
			}
			return "", "", false
		}
		ip := net.ParseIP(hostport)
		if ip != nil && ip.To4() == nil && ip.Equal(net.IPv6loopback) {
			return ip.String(), "", true
		}
		return "", "", false
	}

	if hostport == "127.0.0.1" {
		return "127.0.0.1", "", true
	}
	if strings.EqualFold(hostport, "localhost") {
		return "localhost", "", true
	}
	return "", "", false
}

func isValidPort(p string) bool {
	if p == "" {
		return false
	}
	v, err := strconv.ParseUint(p, 10, 16)
	return err == nil && v > 0
}

func isLoopbackHost(hostport string) bool {
	_, _, ok := parseLoopbackHostPort(hostport)
	return ok
}

func allowWebSocketOrigin(r *http.Request) bool {
	reqHost, reqPort, okReq := parseLoopbackHostPort(r.Host)
	if !okReq {
		return false
	}

	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}

	originURL, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if originURL.Scheme != "http" && originURL.Scheme != "https" {
		return false
	}
	if originURL.User != nil || originURL.Host == "" {
		return false
	}

	originHost, originPort, okOrigin := parseLoopbackHostPort(originURL.Host)
	if !okOrigin {
		return false
	}

	return strings.EqualFold(originHost, reqHost) && originPort == reqPort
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
	if msg.Type != "auth" || validToken == "" || subtle.ConstantTimeCompare([]byte(msg.Token), []byte(validToken)) != 1 {
		closeWithPolicyViolation(conn)
		return false
	}

	return true
}

// HandleWS upgrades the HTTP connection to WebSocket, authenticates the first
// client message, then registers the socket and starts read and write pumps.
func (h *Hub) HandleWS(w http.ResponseWriter, r *http.Request, validToken string) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("websocket upgrade error: %v", err)
		return
	}

	// Bound incoming WebSocket frame sizes before reading any unauthenticated data.
	conn.SetReadLimit(wsMaxReadBytes)

	if !authenticateWebSocket(conn, validToken) {
		return
	}

	writeTimeout := wsWriteTimeout
	pingInterval := wsPingInterval
	pongWait := wsPongWait

	if err := conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		log.Printf("websocket auth ack deadline error: %v", err)
		conn.Close()
		return
	}
	if err := conn.WriteJSON(WSMessage{Type: "auth_ok"}); err != nil {
		log.Printf("websocket auth ack error: %v", err)
		conn.Close()
		return
	}

	client := &wsClient{
		conn:         conn,
		send:         make(chan []byte, wsSendBufferSize),
		done:         make(chan struct{}),
		writeTimeout: writeTimeout,
		pingInterval: pingInterval,
		pongWait:     pongWait,
	}

	h.mu.Lock()
	h.clients[client] = struct{}{}
	h.clientCount.Store(int64(len(h.clients)))
	h.mu.Unlock()

	go h.writePump(client)
	go h.readPump(client)
}

func (h *Hub) removeClient(c *wsClient) {
	h.mu.Lock()
	delete(h.clients, c)
	h.clientCount.Store(int64(len(h.clients)))
	h.mu.Unlock()
}

func (h *Hub) readPump(c *wsClient) {
	defer func() {
		h.removeClient(c)
		c.close()
	}()

	if err := c.conn.SetReadDeadline(time.Now().Add(c.pongWait)); err != nil {
		return
	}
	c.conn.SetPongHandler(func(string) error {
		return c.conn.SetReadDeadline(time.Now().Add(c.pongWait))
	})

	for {
		if _, _, err := c.conn.ReadMessage(); err != nil {
			return
		}
		if err := c.conn.SetReadDeadline(time.Now().Add(c.pongWait)); err != nil {
			return
		}
	}
}

func (h *Hub) writePump(c *wsClient) {
	ticker := time.NewTicker(c.pingInterval)
	defer func() {
		ticker.Stop()
		h.removeClient(c)
		c.close()
	}()

	for {
		select {
		case <-c.done:
			return
		default:
		}
		select {
		case <-c.done:
			return
		case data := <-c.send:
			select {
			case <-c.done:
				return
			default:
			}
			if err := c.conn.SetWriteDeadline(time.Now().Add(c.writeTimeout)); err != nil {
				log.Printf("hub broadcast write deadline error, removing client: %v", err)
				return
			}
			if err := c.conn.WriteMessage(websocket.TextMessage, data); err != nil {
				log.Printf("hub broadcast write error, removing client: %v", err)
				return
			}
		case <-ticker.C:
			select {
			case <-c.done:
				return
			default:
			}
			if err := c.conn.SetWriteDeadline(time.Now().Add(c.writeTimeout)); err != nil {
				return
			}
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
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

// Broadcast sends msg as JSON to every connected client without holding the
// hub lock across network I/O. Slow clients whose send buffers are full are
// evicted and closed asynchronously.
func (h *Hub) Broadcast(msg any) {
	if h.ClientCount() == 0 {
		return
	}

	data, err := json.Marshal(msg)
	if err != nil {
		log.Printf("hub broadcast marshal error: %v", err)
		return
	}

	h.mu.Lock()
	var slow []*wsClient
	for client := range h.clients {
		select {
		case client.send <- data:
		default:
			delete(h.clients, client)
			slow = append(slow, client)
		}
	}
	if len(slow) > 0 {
		h.clientCount.Store(int64(len(h.clients)))
	}
	h.mu.Unlock()

	for _, client := range slow {
		log.Printf("hub broadcast send buffer full, evicting slow client")
		client.close()
	}
}

// ClientCount returns the number of currently connected WebSocket clients.
func (h *Hub) ClientCount() int {
	return int(h.clientCount.Load())
}
