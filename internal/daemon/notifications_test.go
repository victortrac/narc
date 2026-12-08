package daemon

import (
	"context"
	"fmt"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/victortrac/narc/internal/api"
	"github.com/victortrac/narc/internal/config"
	"github.com/victortrac/narc/internal/events"
	"github.com/victortrac/narc/internal/review"
	"github.com/victortrac/narc/internal/watchlist"
)

type fakeNotificationTransport struct {
	supportsActions    bool
	supportsBodyMarkup bool
	notifyErr          error
	nextID             uint32
	notifyCalls        []fakeNotificationCall
	onNotify           func(id uint32)
	onAction           func(uint32, string)
	onClosed           func(uint32)
}

type fakeNotificationCall struct {
	summary string
	body    string
	actions []string
}

func (f *fakeNotificationTransport) SupportsActions() bool {
	return f.supportsActions
}

func (f *fakeNotificationTransport) SupportsBodyMarkup() bool {
	return f.supportsBodyMarkup
}

func (f *fakeNotificationTransport) Notify(summary, body string, actions []string) (uint32, error) {
	if f.notifyErr != nil {
		return 0, f.notifyErr
	}
	f.nextID++
	id := f.nextID
	f.notifyCalls = append(f.notifyCalls, fakeNotificationCall{
		summary: summary,
		body:    body,
		actions: append([]string(nil), actions...),
	})
	if f.onNotify != nil {
		f.onNotify(id)
	}
	return id, nil
}

func (f *fakeNotificationTransport) SetHandlers(onAction func(uint32, string), onClosed func(uint32)) {
	f.onAction = onAction
	f.onClosed = onClosed
}

func (f *fakeNotificationTransport) Close() error {
	return nil
}

func (f *fakeNotificationTransport) triggerAction(id uint32, action string) {
	if f.onAction != nil {
		f.onAction(id, action)
	}
}

type fakePromptNotifier struct {
	mu      sync.Mutex
	prompts []events.Prompt
}

func (f *fakePromptNotifier) NotifyPrompt(prompt events.Prompt) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.prompts = append(f.prompts, prompt)
	return nil
}

func (f *fakePromptNotifier) Prompts() []events.Prompt {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]events.Prompt, len(f.prompts))
	copy(out, f.prompts)
	return out
}

func (f *fakePromptNotifier) Close() error {
	return nil
}

func TestDesktopNotifierNotifyPromptIncludesActionsWhenSupported(t *testing.T) {
	transport := &fakeNotificationTransport{supportsActions: true}
	notifier := newDesktopNotifierWithTransport(transport, func(string) error {
		return nil
	}, func(string) error {
		return nil
	}, func(string) error {
		return nil
	}, func(string) error {
		return nil
	}, func() string {
		return "http://127.0.0.1:8844#token=test&route=settings-policies"
	})

	err := notifier.NotifyPrompt(events.Prompt{
		ID: "prompt-1",
		Event: events.Event{
			Executable: "/usr/bin/cat",
			FilePath:   "/tmp/secret.txt",
			Decision:   "denied",
		},
	})
	if err != nil {
		t.Fatalf("NotifyPrompt() error: %v", err)
	}

	if len(transport.notifyCalls) != 1 {
		t.Fatalf("notify calls = %d, want 1", len(transport.notifyCalls))
	}
	call := transport.notifyCalls[0]
	if call.summary != "narc: denied request" {
		t.Fatalf("summary = %q, want %q", call.summary, "narc: denied request")
	}
	if call.body != "/usr/bin/cat was denied access to /tmp/secret.txt" {
		t.Fatalf("body = %q, want %q", call.body, "/usr/bin/cat was denied access to /tmp/secret.txt")
	}
	wantActions := []string{"ack", "Acknowledge", "silence", "Acknowledge And Silence", "allow", "Allow Future Requests", "edit", "Open Policy Editor"}
	if !reflect.DeepEqual(call.actions, wantActions) {
		t.Fatalf("actions = %v, want %v", call.actions, wantActions)
	}
}

func TestDesktopNotifierNotifyPromptOmitsActionsWhenUnsupported(t *testing.T) {
	transport := &fakeNotificationTransport{supportsActions: false}
	notifier := newDesktopNotifierWithTransport(transport, func(string) error {
		return nil
	}, func(string) error {
		return nil
	}, func(string) error {
		return nil
	}, func(string) error {
		return nil
	}, func() string {
		return "http://127.0.0.1:8844#token=test&route=settings-policies"
	})

	err := notifier.NotifyPrompt(events.Prompt{
		ID: "prompt-1",
		Event: events.Event{
			Executable:      "/usr/bin/curl",
			Type:            events.NetworkConnect,
			DestinationHost: "api.openai.com",
			DestinationPort: 443,
			Decision:        "denied",
		},
	})
	if err != nil {
		t.Fatalf("NotifyPrompt() error: %v", err)
	}

	if len(transport.notifyCalls) != 1 {
		t.Fatalf("notify calls = %d, want 1", len(transport.notifyCalls))
	}
	if len(transport.notifyCalls[0].actions) != 0 {
		t.Fatalf("actions = %v, want none", transport.notifyCalls[0].actions)
	}
}

func TestDesktopNotifierActionAllowRespondsToPrompt(t *testing.T) {
	transport := &fakeNotificationTransport{supportsActions: true}
	var allowedEventID string
	notifier := newDesktopNotifierWithTransport(transport, func(string) error {
		return nil
	}, func(string) error {
		return nil
	}, func(eventID string) error {
		allowedEventID = eventID
		return nil
	}, func(string) error {
		return nil
	}, func() string {
		return "http://127.0.0.1:8844#token=test&route=settings-policies"
	})

	err := notifier.NotifyPrompt(events.Prompt{
		ID: "prompt-1",
		Event: events.Event{
			Executable: "/usr/bin/cat",
			FilePath:   "/tmp/secret.txt",
			Decision:   "denied",
		},
	})
	if err != nil {
		t.Fatalf("NotifyPrompt() error: %v", err)
	}

	transport.triggerAction(1, "allow")

	if allowedEventID != "prompt-1" {
		t.Fatalf("allowedEventID = %q, want %q", allowedEventID, "prompt-1")
	}
}

func TestDesktopNotifierActionOpenNARCUsesBootstrapURL(t *testing.T) {
	transport := &fakeNotificationTransport{supportsActions: true}
	var openedURL string
	notifier := newDesktopNotifierWithTransport(transport, func(string) error {
		return nil
	}, func(string) error {
		return nil
	}, func(string) error {
		return nil
	}, func(url string) error {
		openedURL = url
		return nil
	}, func() string {
		return "http://127.0.0.1:8844#token=test&route=settings-policies"
	})

	err := notifier.NotifyPrompt(events.Prompt{
		ID: "prompt-1",
		Event: events.Event{
			Executable: "/usr/bin/cat",
			FilePath:   "/tmp/secret.txt",
			Decision:   "denied",
		},
	})
	if err != nil {
		t.Fatalf("NotifyPrompt() error: %v", err)
	}

	transport.triggerAction(1, "edit")

	if openedURL != "http://127.0.0.1:8844#token=test&route=settings-policies" {
		t.Fatalf("openedURL = %q, want %q", openedURL, "http://127.0.0.1:8844#token=test&route=settings-policies")
	}
}

func TestForwardPromptsSendsPromptToNotifier(t *testing.T) {
	dir := t.TempDir()
	if _, err := config.Load(dir); err != nil {
		t.Fatalf("config.Load() error: %v", err)
	}
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	silenceStore, err := review.NewStore(filepath.Join(dir, "event-silences.json"))
	if err != nil {
		t.Fatalf("review.NewStore() error: %v", err)
	}
	eventCh := make(chan events.Event, 10)
	processor := events.NewProcessor(eventCh, time.Second, 100)

	d := &Daemon{
		processor: processor,
		server:    api.NewServer(store, silenceStore, processor, "test-token", 8844, dir, nil, nil, nil, nil, nil, nil),
		notifier:  &fakePromptNotifier{},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		d.forwardPrompts(ctx)
		close(done)
	}()

	processor.HandleEvent(events.Event{
		Executable: "/usr/bin/cat",
		FilePath:   "/tmp/secret.txt",
		Decision:   "denied",
	})

	deadline := time.Now().Add(250 * time.Millisecond)
	for time.Now().Before(deadline) {
		if got := d.notifier.(*fakePromptNotifier).Prompts(); len(got) == 1 {
			cancel()
			<-done
			if got[0].Event.FilePath != "/tmp/secret.txt" {
				t.Fatalf("prompt file path = %q, want %q", got[0].Event.FilePath, "/tmp/secret.txt")
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	<-done
	t.Fatal("expected forwardPrompts to invoke the notifier")
}

func TestDBusNotificationTransportIgnoresForgedSignalSendersAndTracksOwnerChanges(t *testing.T) {
	transport := &dbusNotificationTransport{
		signalCh:           make(chan *dbus.Signal, 16),
		done:               make(chan struct{}),
		notificationsOwner: ":1.42",
	}
	defer transport.Close()

	actionCh := make(chan string, 8)
	closedCh := make(chan uint32, 8)
	transport.SetHandlers(func(id uint32, action string) {
		actionCh <- fmt.Sprintf("%d:%s", id, action)
	}, func(id uint32) {
		closedCh <- id
	})

	// Forged ActionInvoked from attacker unique bus name must be ignored.
	transport.signalCh <- &dbus.Signal{
		Sender: ":1.999",
		Path:   dbusNotificationsPath,
		Name:   "org.freedesktop.Notifications.ActionInvoked",
		Body:   []any{uint32(1), "allow"},
	}
	// Forged NotificationClosed from attacker must be ignored.
	transport.signalCh <- &dbus.Signal{
		Sender: ":1.999",
		Path:   dbusNotificationsPath,
		Name:   "org.freedesktop.Notifications.NotificationClosed",
		Body:   []any{uint32(1)},
	}
	// Forged NameOwnerChanged not from org.freedesktop.DBus must be ignored.
	transport.signalCh <- &dbus.Signal{
		Sender: ":1.999",
		Path:   dbusDaemonPath,
		Name:   "org.freedesktop.DBus.NameOwnerChanged",
		Body:   []any{dbusNotificationsName, ":1.42", ":1.999"},
	}
	// Another forged ActionInvoked after forged NameOwnerChanged must still be ignored.
	transport.signalCh <- &dbus.Signal{
		Sender: ":1.999",
		Path:   dbusNotificationsPath,
		Name:   "org.freedesktop.Notifications.ActionInvoked",
		Body:   []any{uint32(2), "allow"},
	}

	// Legitimate signal from current verified owner must be processed.
	transport.signalCh <- &dbus.Signal{
		Sender: ":1.42",
		Path:   dbusNotificationsPath,
		Name:   "org.freedesktop.Notifications.ActionInvoked",
		Body:   []any{uint32(7), "ack"},
	}

	select {
	case got := <-actionCh:
		if got != "7:ack" {
			t.Fatalf("action = %q, want %q", got, "7:ack")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for legitimate ActionInvoked")
	}

	// Legitimate NameOwnerChanged updates owner (e.g. notification daemon restart).
	transport.signalCh <- &dbus.Signal{
		Sender: dbusDaemonName,
		Path:   dbusDaemonPath,
		Name:   "org.freedesktop.DBus.NameOwnerChanged",
		Body:   []any{dbusNotificationsName, ":1.42", ":1.77"},
	}
	// Old owner must now be rejected.
	transport.signalCh <- &dbus.Signal{
		Sender: ":1.42",
		Path:   dbusNotificationsPath,
		Name:   "org.freedesktop.Notifications.ActionInvoked",
		Body:   []any{uint32(8), "allow"},
	}
	// New owner must be accepted.
	transport.signalCh <- &dbus.Signal{
		Sender: ":1.77",
		Path:   dbusNotificationsPath,
		Name:   "org.freedesktop.Notifications.NotificationClosed",
		Body:   []any{uint32(9)},
	}

	select {
	case got := <-closedCh:
		if got != 9 {
			t.Fatalf("closed id = %d, want 9", got)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for legitimate NotificationClosed from new owner")
	}

	// Ensure no forged action slipped through.
	select {
	case unexpected := <-actionCh:
		t.Fatalf("unexpected action processed: %q", unexpected)
	case <-time.After(30 * time.Millisecond):
	}

	// Double Close must be safe (guarded by sync.Once).
	if err := transport.Close(); err != nil {
		t.Fatalf("first Close() error: %v", err)
	}
	if err := transport.Close(); err != nil {
		t.Fatalf("second Close() error: %v", err)
	}
}

func TestDBusNotificationTransportActionDoesNotBlockSignalReader(t *testing.T) {
	transport := &dbusNotificationTransport{
		signalCh:           make(chan *dbus.Signal, 16),
		done:               make(chan struct{}),
		notificationsOwner: ":1.42",
	}
	defer transport.Close()

	blockAction := make(chan struct{})
	closedCh := make(chan uint32, 1)
	transport.SetHandlers(func(uint32, string) {
		<-blockAction
	}, func(id uint32) {
		closedCh <- id
	})

	transport.signalCh <- &dbus.Signal{
		Sender: ":1.42",
		Path:   dbusNotificationsPath,
		Name:   "org.freedesktop.Notifications.ActionInvoked",
		Body:   []any{uint32(1), "allow"},
	}
	transport.signalCh <- &dbus.Signal{
		Sender: ":1.42",
		Path:   dbusNotificationsPath,
		Name:   "org.freedesktop.Notifications.NotificationClosed",
		Body:   []any{uint32(2)},
	}

	select {
	case got := <-closedCh:
		if got != 2 {
			t.Fatalf("closed id = %d, want 2", got)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked onAction stalled the D-Bus signal reader")
	}
	close(blockAction)
}

func TestDesktopNotifierEscapesMarkupWhenBodyMarkupSupported(t *testing.T) {
	transport := &fakeNotificationTransport{
		supportsActions:    true,
		supportsBodyMarkup: true,
	}
	notifier := newDesktopNotifierWithTransport(transport, nil, nil, nil, nil, nil)

	err := notifier.NotifyPrompt(events.Prompt{
		ID: "prompt-markup",
		Event: events.Event{
			Executable: `/tmp/<b>evil&"bin"</b>`,
			FilePath:   `/tmp/<a href="http://evil">secret</a>`,
			Decision:   "denied",
		},
	})
	if err != nil {
		t.Fatalf("NotifyPrompt() error: %v", err)
	}
	if len(transport.notifyCalls) != 1 {
		t.Fatalf("notify calls = %d, want 1", len(transport.notifyCalls))
	}
	wantBody := `/tmp/&lt;b&gt;evil&amp;&#34;bin&#34;&lt;/b&gt; was denied access to /tmp/&lt;a href=&#34;http://evil&#34;&gt;secret&lt;/a&gt;`
	if got := transport.notifyCalls[0].body; got != wantBody {
		t.Fatalf("body = %q, want %q", got, wantBody)
	}
}

func TestDesktopNotifierLeavesPlainTextWhenBodyMarkupUnsupported(t *testing.T) {
	transport := &fakeNotificationTransport{
		supportsActions:    false,
		supportsBodyMarkup: false,
	}
	notifier := newDesktopNotifierWithTransport(transport, nil, nil, nil, nil, nil)

	err := notifier.NotifyPrompt(events.Prompt{
		ID: "prompt-plain",
		Event: events.Event{
			Executable: "/tmp/a&b",
			FilePath:   "/tmp/<secret>",
			Decision:   "denied",
		},
	})
	if err != nil {
		t.Fatalf("NotifyPrompt() error: %v", err)
	}
	wantBody := "/tmp/a&b was denied access to /tmp/<secret>"
	if got := transport.notifyCalls[0].body; got != wantBody {
		t.Fatalf("body = %q, want %q", got, wantBody)
	}
}

func TestDesktopNotifierReconcilesActionArrivingDuringNotifyAndCapsPrompts(t *testing.T) {
	var allowed []string
	var transport *fakeNotificationTransport
	var notifier *desktopNotifier

	transport = &fakeNotificationTransport{
		supportsActions: true,
		onNotify: func(id uint32) {
			// Simulate ActionInvoked arriving before Notify returns.
			if id == 1 {
				transport.triggerAction(id, "allow")
			}
		},
	}
	notifier = newDesktopNotifierWithTransport(transport, nil, nil, func(eventID string) error {
		allowed = append(allowed, eventID)
		return nil
	}, nil, nil)
	notifier.maxPrompts = 3

	if err := notifier.NotifyPrompt(events.Prompt{ID: "early-1", Event: events.Event{FilePath: "/tmp/a"}}); err != nil {
		t.Fatalf("NotifyPrompt(early-1) error: %v", err)
	}
	if len(allowed) != 1 || allowed[0] != "early-1" {
		t.Fatalf("allowed = %v, want [early-1]", allowed)
	}

	// Verify prompt map eviction cap.
	for i := 0; i < 5; i++ {
		if err := notifier.NotifyPrompt(events.Prompt{ID: fmt.Sprintf("p-%d", i), Event: events.Event{FilePath: "/tmp/x"}}); err != nil {
			t.Fatalf("NotifyPrompt(p-%d) error: %v", i, err)
		}
	}
	notifier.mu.Lock()
	count := len(notifier.prompts)
	notifier.mu.Unlock()
	if count > 3 {
		t.Fatalf("tracked prompts = %d, want <= 3", count)
	}
}
