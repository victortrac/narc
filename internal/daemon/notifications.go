package daemon

import (
	"fmt"
	"html"
	"log"
	"os/exec"
	"sync"

	"github.com/godbus/dbus/v5"
	"github.com/victortrac/narc/internal/events"
)

const (
	dbusNotificationsName   = "org.freedesktop.Notifications"
	dbusNotificationsPath   = dbus.ObjectPath("/org/freedesktop/Notifications")
	dbusDaemonName          = "org.freedesktop.DBus"
	dbusDaemonPath          = dbus.ObjectPath("/org/freedesktop/DBus")
	maxTrackedNotifications = 256
)

type promptNotifier interface {
	NotifyPrompt(prompt events.Prompt) error
	Close() error
}

type notificationTransport interface {
	SupportsActions() bool
	SupportsBodyMarkup() bool
	Notify(summary, body string, actions []string) (uint32, error)
	SetHandlers(onAction func(uint32, string), onClosed func(uint32))
	Close() error
}

type noopPromptNotifier struct{}

func (noopPromptNotifier) NotifyPrompt(events.Prompt) error { return nil }
func (noopPromptNotifier) Close() error                     { return nil }

type desktopNotifier struct {
	transport        notificationTransport
	acknowledgeEvent func(eventID string) error
	silenceEvent     func(eventID string) error
	allowFutureEvent func(eventID string) error
	openURL          func(string) error
	policyEditorURL  func() string

	mu             sync.Mutex
	prompts        map[uint32]events.Prompt
	promptOrder    []uint32
	inFlightNotify int
	pendingActions map[uint32][]string
	pendingClosed  map[uint32]struct{}
	maxPrompts     int
}

func newDesktopNotifier(
	acknowledgeEvent func(eventID string) error,
	silenceEvent func(eventID string) error,
	allowFutureEvent func(eventID string) error,
	openURL func(string) error,
	policyEditorURL func() string,
) promptNotifier {
	transport, err := newDBusNotificationTransport()
	if err != nil {
		return noopPromptNotifier{}
	}
	return newDesktopNotifierWithTransport(transport, acknowledgeEvent, silenceEvent, allowFutureEvent, openURL, policyEditorURL)
}

func newDesktopNotifierWithTransport(
	transport notificationTransport,
	acknowledgeEvent func(eventID string) error,
	silenceEvent func(eventID string) error,
	allowFutureEvent func(eventID string) error,
	openURL func(string) error,
	policyEditorURL func() string,
) *desktopNotifier {
	n := &desktopNotifier{
		transport:        transport,
		acknowledgeEvent: acknowledgeEvent,
		silenceEvent:     silenceEvent,
		allowFutureEvent: allowFutureEvent,
		openURL:          openURL,
		policyEditorURL:  policyEditorURL,
		prompts:          make(map[uint32]events.Prompt),
		pendingActions:   make(map[uint32][]string),
		pendingClosed:    make(map[uint32]struct{}),
		maxPrompts:       maxTrackedNotifications,
	}
	if n.openURL == nil {
		n.openURL = openBrowserURL
	}
	if n.policyEditorURL == nil {
		n.policyEditorURL = func() string { return "" }
	}
	if n.transport != nil {
		n.transport.SetHandlers(n.handleAction, n.handleClosed)
	}
	return n
}

func (n *desktopNotifier) NotifyPrompt(prompt events.Prompt) error {
	if n == nil || n.transport == nil {
		return nil
	}

	summary, body := promptNotificationContent(prompt, n.transport.SupportsBodyMarkup())
	var actions []string
	if n.transport.SupportsActions() {
		actions = []string{
			"ack", "Acknowledge",
			"silence", "Acknowledge And Silence",
			"allow", "Allow Future Requests",
			"edit", "Open Policy Editor",
		}
	}

	n.mu.Lock()
	n.inFlightNotify++
	n.mu.Unlock()

	id, err := n.transport.Notify(summary, body, actions)

	n.mu.Lock()
	n.inFlightNotify--
	if err != nil {
		if n.inFlightNotify == 0 {
			clear(n.pendingActions)
			clear(n.pendingClosed)
		}
		n.mu.Unlock()
		return err
	}

	queuedActions := n.pendingActions[id]
	delete(n.pendingActions, id)
	_, wasClosed := n.pendingClosed[id]
	delete(n.pendingClosed, id)

	if !wasClosed || len(queuedActions) > 0 {
		n.storePromptLocked(id, prompt)
	}
	if n.inFlightNotify == 0 {
		clear(n.pendingActions)
		clear(n.pendingClosed)
	}
	n.mu.Unlock()

	for _, action := range queuedActions {
		n.handleAction(id, action)
	}
	if wasClosed {
		n.handleClosed(id)
	}
	return nil
}

func (n *desktopNotifier) storePromptLocked(id uint32, prompt events.Prompt) {
	limit := n.maxPrompts
	if limit <= 0 {
		limit = maxTrackedNotifications
	}
	if _, exists := n.prompts[id]; !exists {
		n.promptOrder = append(n.promptOrder, id)
	}
	n.prompts[id] = prompt
	for len(n.prompts) > limit && len(n.promptOrder) > 0 {
		oldest := n.promptOrder[0]
		n.promptOrder[0] = 0
		n.promptOrder = n.promptOrder[1:]
		if oldest == id {
			continue
		}
		delete(n.prompts, oldest)
	}
	if len(n.promptOrder) > limit*2 {
		compacted := make([]uint32, 0, len(n.prompts))
		for _, pid := range n.promptOrder {
			if _, ok := n.prompts[pid]; ok {
				compacted = append(compacted, pid)
			}
		}
		n.promptOrder = compacted
	}
}

func (n *desktopNotifier) Close() error {
	if n == nil || n.transport == nil {
		return nil
	}
	return n.transport.Close()
}

func (n *desktopNotifier) handleAction(notificationID uint32, action string) {
	n.mu.Lock()
	prompt, ok := n.prompts[notificationID]
	if !ok {
		if n.inFlightNotify > 0 && len(n.pendingActions) < maxTrackedNotifications {
			n.pendingActions[notificationID] = append(n.pendingActions[notificationID], action)
		}
		n.mu.Unlock()
		return
	}
	n.mu.Unlock()

	switch action {
	case "ack":
		if n.acknowledgeEvent != nil {
			if err := n.acknowledgeEvent(prompt.ID); err != nil {
				log.Printf("warning: acknowledging denied event from notification: %v", err)
			}
		}
		n.handleClosed(notificationID)
	case "silence":
		if n.silenceEvent != nil {
			if err := n.silenceEvent(prompt.ID); err != nil {
				log.Printf("warning: silencing denied event from notification: %v", err)
			}
		}
		n.handleClosed(notificationID)
	case "allow":
		if n.allowFutureEvent != nil {
			if err := n.allowFutureEvent(prompt.ID); err != nil {
				log.Printf("warning: allowing denied event from notification: %v", err)
			}
		}
		n.handleClosed(notificationID)
	case "edit":
		if n.openURL == nil {
			return
		}
		url := n.policyEditorURL()
		if url == "" {
			return
		}
		if err := n.openURL(url); err != nil {
			log.Printf("warning: opening narc UI from notification: %v", err)
		}
	}
}

func (n *desktopNotifier) handleClosed(notificationID uint32) {
	n.mu.Lock()
	if _, ok := n.prompts[notificationID]; ok {
		delete(n.prompts, notificationID)
	} else if n.inFlightNotify > 0 && len(n.pendingClosed) < maxTrackedNotifications {
		n.pendingClosed[notificationID] = struct{}{}
	}
	n.mu.Unlock()
}

func promptNotificationContent(prompt events.Prompt, escapeMarkup bool) (string, string) {
	process := prompt.Event.Executable
	if process == "" {
		process = prompt.Event.Comm
	}
	if process == "" {
		process = "process"
	}

	resource := eventResourceLabel(prompt.Event)
	if escapeMarkup {
		process = html.EscapeString(process)
		resource = html.EscapeString(resource)
	}

	if prompt.Event.Type == events.NetworkConnect || prompt.Event.DestinationIP != "" {
		return "narc: denied request", fmt.Sprintf("%s was denied connection to %s", process, resource)
	}

	return "narc: denied request", fmt.Sprintf("%s was denied access to %s", process, resource)
}

func openBrowserURL(url string) error {
	cmd := exec.Command("xdg-open", url)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		_ = cmd.Wait()
	}()
	return nil
}

type dbusNotificationTransport struct {
	conn               *dbus.Conn
	obj                dbus.BusObject
	signalCh           chan *dbus.Signal
	done               chan struct{}
	supportsActions    bool
	supportsBodyMarkup bool
	ownerMu            sync.RWMutex
	notificationsOwner string
	handlersOnce       sync.Once
	closeOnce          sync.Once
	closeErr           error
}

func newDBusNotificationTransport() (notificationTransport, error) {
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return nil, err
	}

	obj := conn.Object(dbusNotificationsName, dbusNotificationsPath)
	var capabilities []string
	if err := obj.Call("org.freedesktop.Notifications.GetCapabilities", 0).Store(&capabilities); err != nil {
		conn.Close()
		return nil, err
	}

	var owner string
	if err := conn.BusObject().Call("org.freedesktop.DBus.GetNameOwner", 0, dbusNotificationsName).Store(&owner); err != nil || owner == "" {
		conn.Close()
		if err == nil {
			err = fmt.Errorf("empty bus owner for %s", dbusNotificationsName)
		}
		return nil, err
	}

	transport := &dbusNotificationTransport{
		conn:               conn,
		obj:                obj,
		signalCh:           make(chan *dbus.Signal, 16),
		done:               make(chan struct{}),
		supportsActions:    containsCapability(capabilities, "actions"),
		supportsBodyMarkup: containsCapability(capabilities, "body-markup"),
		notificationsOwner: owner,
	}

	if err := conn.AddMatchSignal(
		dbus.WithMatchSender(dbusNotificationsName),
		dbus.WithMatchObjectPath(dbusNotificationsPath),
		dbus.WithMatchInterface(dbusNotificationsName),
		dbus.WithMatchMember("ActionInvoked"),
	); err != nil {
		conn.Close()
		return nil, err
	}
	if err := conn.AddMatchSignal(
		dbus.WithMatchSender(dbusNotificationsName),
		dbus.WithMatchObjectPath(dbusNotificationsPath),
		dbus.WithMatchInterface(dbusNotificationsName),
		dbus.WithMatchMember("NotificationClosed"),
	); err != nil {
		conn.Close()
		return nil, err
	}
	if err := conn.AddMatchSignal(
		dbus.WithMatchSender(dbusDaemonName),
		dbus.WithMatchObjectPath(dbusDaemonPath),
		dbus.WithMatchInterface(dbusDaemonName),
		dbus.WithMatchMember("NameOwnerChanged"),
		dbus.WithMatchArg(0, dbusNotificationsName),
	); err != nil {
		conn.Close()
		return nil, err
	}

	conn.Signal(transport.signalCh)
	return transport, nil
}

func (t *dbusNotificationTransport) SupportsActions() bool {
	return t.supportsActions
}

func (t *dbusNotificationTransport) SupportsBodyMarkup() bool {
	return t.supportsBodyMarkup
}

func (t *dbusNotificationTransport) currentNotificationsOwner() string {
	t.ownerMu.RLock()
	defer t.ownerMu.RUnlock()
	return t.notificationsOwner
}

func (t *dbusNotificationTransport) setNotificationsOwner(owner string) {
	t.ownerMu.Lock()
	t.notificationsOwner = owner
	t.ownerMu.Unlock()
}

func (t *dbusNotificationTransport) Notify(summary, body string, actions []string) (uint32, error) {
	hints := map[string]dbus.Variant{
		"urgency": dbus.MakeVariant(byte(2)),
	}

	var id uint32
	err := t.obj.Call(
		"org.freedesktop.Notifications.Notify",
		0,
		"NARC",
		uint32(0),
		"dialog-warning",
		summary,
		body,
		actions,
		hints,
		int32(0),
	).Store(&id)
	if err != nil {
		return 0, err
	}
	return id, nil
}

func (t *dbusNotificationTransport) handleSignal(signal *dbus.Signal, onAction func(uint32, string), onClosed func(uint32)) {
	if signal == nil {
		return
	}

	switch signal.Name {
	case "org.freedesktop.DBus.NameOwnerChanged":
		if signal.Sender != dbusDaemonName || len(signal.Body) < 3 {
			return
		}
		name, ok := signal.Body[0].(string)
		if !ok || name != dbusNotificationsName {
			return
		}
		newOwner, ok := signal.Body[2].(string)
		if !ok {
			return
		}
		t.setNotificationsOwner(newOwner)
	case "org.freedesktop.Notifications.ActionInvoked":
		owner := t.currentNotificationsOwner()
		if owner == "" || signal.Sender != owner || len(signal.Body) < 2 {
			return
		}
		id, ok := signal.Body[0].(uint32)
		if !ok {
			return
		}
		action, ok := signal.Body[1].(string)
		if !ok {
			return
		}
		if onAction != nil {
			go onAction(id, action)
		}
	case "org.freedesktop.Notifications.NotificationClosed":
		owner := t.currentNotificationsOwner()
		if owner == "" || signal.Sender != owner || len(signal.Body) < 1 {
			return
		}
		id, ok := signal.Body[0].(uint32)
		if !ok {
			return
		}
		if onClosed != nil {
			onClosed(id)
		}
	}
}

func (t *dbusNotificationTransport) SetHandlers(onAction func(uint32, string), onClosed func(uint32)) {
	t.handlersOnce.Do(func() {
		go func() {
			for {
				select {
				case <-t.done:
					return
				case signal, ok := <-t.signalCh:
					if !ok || signal == nil {
						return
					}
					t.handleSignal(signal, onAction, onClosed)
				}
			}
		}()
	})
}

func (t *dbusNotificationTransport) Close() error {
	t.closeOnce.Do(func() {
		if t.done != nil {
			close(t.done)
		}
		if t.conn != nil {
			t.conn.RemoveSignal(t.signalCh)
			t.closeErr = t.conn.Close()
		}
	})
	return t.closeErr
}

func containsCapability(capabilities []string, want string) bool {
	for _, capability := range capabilities {
		if capability == want {
			return true
		}
	}
	return false
}
