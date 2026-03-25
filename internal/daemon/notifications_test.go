package daemon

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/victortrac/auditor/internal/api"
	"github.com/victortrac/auditor/internal/config"
	"github.com/victortrac/auditor/internal/events"
	"github.com/victortrac/auditor/internal/review"
	"github.com/victortrac/auditor/internal/watchlist"
)

type fakeNotificationTransport struct {
	supportsActions bool
	notifyErr       error
	nextID          uint32
	notifyCalls     []fakeNotificationCall
	onAction        func(uint32, string)
	onClosed        func(uint32)
}

type fakeNotificationCall struct {
	summary string
	body    string
	actions []string
}

func (f *fakeNotificationTransport) SupportsActions() bool {
	return f.supportsActions
}

func (f *fakeNotificationTransport) Notify(summary, body string, actions []string) (uint32, error) {
	if f.notifyErr != nil {
		return 0, f.notifyErr
	}
	f.nextID++
	f.notifyCalls = append(f.notifyCalls, fakeNotificationCall{
		summary: summary,
		body:    body,
		actions: append([]string(nil), actions...),
	})
	return f.nextID, nil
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
	prompts []events.Prompt
}

func (f *fakePromptNotifier) NotifyPrompt(prompt events.Prompt) error {
	f.prompts = append(f.prompts, prompt)
	return nil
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
	if call.summary != "auditor: denied request" {
		t.Fatalf("summary = %q, want %q", call.summary, "auditor: denied request")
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

func TestDesktopNotifierActionOpenAuditorUsesBootstrapURL(t *testing.T) {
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
		server:    api.NewServer(store, silenceStore, processor, "test-token", 8844, dir, nil, nil, nil, nil),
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
		if got := d.notifier.(*fakePromptNotifier).prompts; len(got) == 1 {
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
