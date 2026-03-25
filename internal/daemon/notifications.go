package daemon

import (
	"fmt"
	"log"
	"os/exec"
	"sync"

	"github.com/godbus/dbus/v5"
	"github.com/victortrac/auditor/internal/events"
)

type promptNotifier interface {
	NotifyPrompt(prompt events.Prompt) error
	Close() error
}

type notificationTransport interface {
	SupportsActions() bool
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

	mu      sync.Mutex
	prompts map[uint32]events.Prompt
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

	summary, body := promptNotificationContent(prompt)
	var actions []string
	if n.transport.SupportsActions() {
		actions = []string{
			"ack", "Acknowledge",
			"silence", "Acknowledge And Silence",
			"allow", "Allow Future Requests",
			"edit", "Open Policy Editor",
		}
	}

	id, err := n.transport.Notify(summary, body, actions)
	if err != nil {
		return err
	}

	n.mu.Lock()
	n.prompts[id] = prompt
	n.mu.Unlock()
	return nil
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
	n.mu.Unlock()
	if !ok {
		return
	}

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
			log.Printf("warning: opening auditor UI from notification: %v", err)
		}
	}
}

func (n *desktopNotifier) handleClosed(notificationID uint32) {
	n.mu.Lock()
	delete(n.prompts, notificationID)
	n.mu.Unlock()
}

func promptNotificationContent(prompt events.Prompt) (string, string) {
	process := prompt.Event.Executable
	if process == "" {
		process = prompt.Event.Comm
	}
	if process == "" {
		process = "process"
	}

	if prompt.Event.Type == events.NetworkConnect || prompt.Event.DestinationIP != "" {
		return "auditor: denied request", fmt.Sprintf("%s was denied connection to %s", process, eventResourceLabel(prompt.Event))
	}

	return "auditor: denied request", fmt.Sprintf("%s was denied access to %s", process, eventResourceLabel(prompt.Event))
}

func openBrowserURL(url string) error {
	return exec.Command("xdg-open", url).Start()
}

type dbusNotificationTransport struct {
	conn            *dbus.Conn
	obj             dbus.BusObject
	signalCh        chan *dbus.Signal
	done            chan struct{}
	supportsActions bool
	handlersOnce    sync.Once
}

func newDBusNotificationTransport() (notificationTransport, error) {
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return nil, err
	}

	obj := conn.Object("org.freedesktop.Notifications", dbus.ObjectPath("/org/freedesktop/Notifications"))
	var capabilities []string
	if err := obj.Call("org.freedesktop.Notifications.GetCapabilities", 0).Store(&capabilities); err != nil {
		conn.Close()
		return nil, err
	}

	transport := &dbusNotificationTransport{
		conn:            conn,
		obj:             obj,
		signalCh:        make(chan *dbus.Signal, 16),
		done:            make(chan struct{}),
		supportsActions: containsCapability(capabilities, "actions"),
	}

	if err := conn.AddMatchSignal(
		dbus.WithMatchObjectPath(dbus.ObjectPath("/org/freedesktop/Notifications")),
		dbus.WithMatchInterface("org.freedesktop.Notifications"),
		dbus.WithMatchMember("ActionInvoked"),
	); err != nil {
		conn.Close()
		return nil, err
	}
	if err := conn.AddMatchSignal(
		dbus.WithMatchObjectPath(dbus.ObjectPath("/org/freedesktop/Notifications")),
		dbus.WithMatchInterface("org.freedesktop.Notifications"),
		dbus.WithMatchMember("NotificationClosed"),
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

func (t *dbusNotificationTransport) Notify(summary, body string, actions []string) (uint32, error) {
	hints := map[string]dbus.Variant{
		"urgency": dbus.MakeVariant(byte(2)),
	}

	var id uint32
	err := t.obj.Call(
		"org.freedesktop.Notifications.Notify",
		0,
		"Auditor",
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

					switch signal.Name {
					case "org.freedesktop.Notifications.ActionInvoked":
						if len(signal.Body) < 2 {
							continue
						}
						id, ok := signal.Body[0].(uint32)
						if !ok {
							continue
						}
						action, ok := signal.Body[1].(string)
						if !ok {
							continue
						}
						if onAction != nil {
							onAction(id, action)
						}
					case "org.freedesktop.Notifications.NotificationClosed":
						if len(signal.Body) < 1 {
							continue
						}
						id, ok := signal.Body[0].(uint32)
						if !ok {
							continue
						}
						if onClosed != nil {
							onClosed(id)
						}
					}
				}
			}
		}()
	})
}

func (t *dbusNotificationTransport) Close() error {
	close(t.done)
	t.conn.RemoveSignal(t.signalCh)
	return t.conn.Close()
}

func containsCapability(capabilities []string, want string) bool {
	for _, capability := range capabilities {
		if capability == want {
			return true
		}
	}
	return false
}
