package events

import (
	"fmt"
	"testing"
	"time"
)

func makeEvent(executable, filePath string) Event {
	return Event{
		Type:       FileAccess,
		PID:        1234,
		TGID:       1234,
		UID:        1000,
		Comm:       "testproc",
		Executable: executable,
		FilePath:   filePath,
		Decision:   "denied",
	}
}

func makeNetworkEvent(executable, destIP string, destPort uint16) Event {
	return Event{
		Type:            NetworkConnect,
		PID:             1234,
		TGID:            1234,
		UID:             1000,
		Comm:            "testproc",
		Executable:      executable,
		DestinationIP:   destIP,
		DestinationPort: destPort,
		Decision:        "denied",
	}
}

func TestProcessorDeduplication(t *testing.T) {
	eventCh := make(chan Event, 10)
	p := NewProcessor(eventCh, 5*time.Second, 10000)

	e := makeEvent("/usr/bin/cat", "/etc/passwd")

	p.HandleEvent(e)
	time.Sleep(10 * time.Millisecond)

	prompts := p.PendingPrompts()
	if len(prompts) != 1 {
		t.Fatalf("expected 1 pending prompt after first event, got %d", len(prompts))
	}

	// Send identical event within dedupTTL — should be suppressed
	p.HandleEvent(e)
	time.Sleep(10 * time.Millisecond)

	prompts = p.PendingPrompts()
	if len(prompts) != 1 {
		t.Fatalf("expected still 1 pending prompt after duplicate event, got %d", len(prompts))
	}

	events := p.Events()
	if len(events) != 1 {
		t.Fatalf("expected 1 event in log (duplicate suppressed), got %d", len(events))
	}
}

func TestProcessorDifferentEventTypesNotDeduplicated(t *testing.T) {
	eventCh := make(chan Event, 10)
	p := NewProcessor(eventCh, 5*time.Second, 10000)

	fileEvent := makeEvent("/usr/bin/curl", "/home/victor/.aws/credentials")
	networkEvent := makeNetworkEvent("/usr/bin/curl", "34.199.54.113", 443)

	p.HandleEvent(fileEvent)
	p.HandleEvent(networkEvent)

	events := p.Events()
	if len(events) != 2 {
		t.Fatalf("expected 2 events in log, got %d", len(events))
	}
}

func TestProcessorDifferentEventsNotDeduplicated(t *testing.T) {
	eventCh := make(chan Event, 10)
	p := NewProcessor(eventCh, 5*time.Second, 10000)

	e1 := makeEvent("/usr/bin/cat", "/etc/passwd")
	e2 := makeEvent("/usr/bin/ls", "/etc/passwd")

	p.HandleEvent(e1)
	p.HandleEvent(e2)
	time.Sleep(10 * time.Millisecond)

	prompts := p.PendingPrompts()
	if len(prompts) != 2 {
		t.Fatalf("expected 2 pending prompts for different executables, got %d", len(prompts))
	}

	events := p.Events()
	if len(events) != 2 {
		t.Fatalf("expected 2 events in log, got %d", len(events))
	}
}

func TestProcessorRespondToPrompt(t *testing.T) {
	eventCh := make(chan Event, 10)
	p := NewProcessor(eventCh, 5*time.Second, 10000)

	e := makeEvent("/usr/bin/vim", "/etc/hosts")
	p.HandleEvent(e)
	time.Sleep(10 * time.Millisecond)

	prompts := p.PendingPrompts()
	if len(prompts) != 1 {
		t.Fatalf("expected 1 pending prompt, got %d", len(prompts))
	}

	promptID := prompts[0].ID
	ok := p.RespondToPrompt(promptID, "allowed")
	if !ok {
		t.Fatal("RespondToPrompt returned false, expected true")
	}

	prompt, found := p.GetPrompt(promptID)
	if !found {
		t.Fatal("GetPrompt returned not found after response")
	}
	if !prompt.Responded {
		t.Error("expected prompt.Responded to be true")
	}
	if prompt.Event.Decision != "allowed" {
		t.Errorf("expected decision 'allowed', got %q", prompt.Event.Decision)
	}

	evts := p.Events()
	if len(evts) != 1 {
		t.Fatalf("expected 1 event in log, got %d", len(evts))
	}
	if evts[0].Decision != "allowed" {
		t.Errorf("expected logged event decision 'allowed', got %q", evts[0].Decision)
	}

	pending := p.PendingPrompts()
	if len(pending) != 0 {
		t.Fatalf("expected 0 pending prompts after response, got %d", len(pending))
	}
}

func TestProcessorRecordDecisionEventSkipsPrompt(t *testing.T) {
	eventCh := make(chan Event, 10)
	p := NewProcessor(eventCh, 5*time.Second, 10000)

	e := makeEvent("/usr/bin/cat", "/home/victor/.ssh/id_ed25519.pub")
	e.Decision = "denied"

	recorded, ok := p.RecordEvent(e)
	if !ok {
		t.Fatal("RecordEvent returned false, expected event to be recorded")
	}
	if recorded.Decision != "denied" {
		t.Fatalf("recorded.Decision = %q, want %q", recorded.Decision, "denied")
	}

	if !recorded.NeedsReview {
		t.Fatal("expected denied event to need review")
	}

	if pending := p.PendingPrompts(); len(pending) != 1 {
		t.Fatalf("expected 1 denied review item, got %d", len(pending))
	}

	evts := p.Events()
	if len(evts) != 1 {
		t.Fatalf("expected 1 event in log, got %d", len(evts))
	}
	if evts[0].Decision != "denied" {
		t.Fatalf("logged event decision = %q, want %q", evts[0].Decision, "denied")
	}
}

func TestProcessorRecordNetworkDecisionEventSkipsPrompt(t *testing.T) {
	eventCh := make(chan Event, 10)
	p := NewProcessor(eventCh, 5*time.Second, 10000)

	e := makeNetworkEvent("/usr/bin/curl", "8.8.8.8", 443)
	e.Decision = "denied"

	recorded, ok := p.RecordEvent(e)
	if !ok {
		t.Fatal("RecordEvent returned false, expected event to be recorded")
	}
	if recorded.Decision != "denied" {
		t.Fatalf("recorded.Decision = %q, want %q", recorded.Decision, "denied")
	}
	if !recorded.NeedsReview {
		t.Fatal("expected denied network event to need review")
	}
	if pending := p.PendingPrompts(); len(pending) != 1 {
		t.Fatalf("expected 1 denied review item, got %d", len(pending))
	}
	if recorded.DestinationIP != "8.8.8.8" || recorded.DestinationPort != 443 {
		t.Fatalf("recorded destination = %s:%d, want %s:%d", recorded.DestinationIP, recorded.DestinationPort, "8.8.8.8", 443)
	}
}

func TestProcessorPendingDecisionNoLongerCreatesReviewItem(t *testing.T) {
	eventCh := make(chan Event, 10)
	p := NewProcessor(eventCh, 5*time.Second, 10000)

	e := makeEvent("/usr/bin/cat", "/etc/passwd")
	e.Decision = "pending"

	recorded, ok := p.RecordEvent(e)
	if !ok {
		t.Fatal("RecordEvent returned false, expected event to be recorded")
	}
	if recorded.NeedsReview {
		t.Fatal("expected pending event to not need denied-event review")
	}
	if pending := p.PendingPrompts(); len(pending) != 0 {
		t.Fatalf("expected 0 denied review items, got %d", len(pending))
	}
}

func TestProcessorReviewDeniedEventMarksReviewedAndRemovesQueueItem(t *testing.T) {
	eventCh := make(chan Event, 10)
	p := NewProcessor(eventCh, 5*time.Second, 10000)

	recorded, ok := p.RecordEvent(Event{
		Type:       FileAccess,
		PID:        1234,
		TGID:       1234,
		UID:        1000,
		Comm:       "cat",
		Executable: "/usr/bin/cat",
		FilePath:   "/tmp/secret.txt",
		Decision:   "denied",
	})
	if !ok {
		t.Fatal("RecordEvent returned false, expected event to be recorded")
	}

	reviewedAt := time.Unix(1710000000, 0).UTC()
	updated, ok := p.ReviewEvent(recorded.ID, "ack", reviewedAt)
	if !ok {
		t.Fatal("ReviewEvent returned false, expected update")
	}

	if updated.NeedsReview {
		t.Fatal("expected reviewed event to leave the review queue")
	}
	if updated.ReviewAction != "ack" {
		t.Fatalf("review action = %q, want %q", updated.ReviewAction, "ack")
	}
	if updated.ReviewedAt == nil || !updated.ReviewedAt.Equal(reviewedAt) {
		t.Fatalf("reviewed_at = %v, want %v", updated.ReviewedAt, reviewedAt)
	}
	if pending := p.PendingPrompts(); len(pending) != 0 {
		t.Fatalf("expected 0 denied review items after ack, got %d", len(pending))
	}
}

func TestProcessorPreservesTaintMetadata(t *testing.T) {
	eventCh := make(chan Event, 10)
	p := NewProcessor(eventCh, 5*time.Second, 10000)

	e := makeNetworkEvent("/usr/bin/curl", "8.8.8.8", 443)
	e.Tainted = true
	e.ProviderTags = []string{"aws"}
	e.TaintReason = "child of tainted pid 100"

	recorded, ok := p.RecordEvent(e)
	if !ok {
		t.Fatal("RecordEvent returned false, expected event to be recorded")
	}
	if !recorded.Tainted {
		t.Fatal("expected recorded event to remain tainted")
	}
	if len(recorded.ProviderTags) != 1 || recorded.ProviderTags[0] != "aws" {
		t.Fatalf("recorded.ProviderTags = %v, want [aws]", recorded.ProviderTags)
	}
	if recorded.TaintReason != "child of tainted pid 100" {
		t.Fatalf("recorded.TaintReason = %q, want %q", recorded.TaintReason, "child of tainted pid 100")
	}
}

func TestProcessorPendingPrompts(t *testing.T) {
	eventCh := make(chan Event, 10)
	p := NewProcessor(eventCh, 5*time.Second, 10000)

	e1 := makeEvent("/usr/bin/curl", "/etc/resolv.conf")
	e2 := makeEvent("/usr/bin/wget", "/etc/resolv.conf")

	p.HandleEvent(e1)
	p.HandleEvent(e2)
	time.Sleep(10 * time.Millisecond)

	pending := p.PendingPrompts()
	if len(pending) != 2 {
		t.Fatalf("expected 2 pending prompts, got %d", len(pending))
	}

	for _, pr := range pending {
		if pr.Responded {
			t.Errorf("prompt %s should not be responded yet", pr.ID)
		}
		if pr.Event.Decision != "denied" {
			t.Errorf("expected decision 'denied', got %q", pr.Event.Decision)
		}
	}
}

func TestProcessorEventLogCapped(t *testing.T) {
	eventCh := make(chan Event, 10)
	maxEvents := 5
	p := NewProcessor(eventCh, 50*time.Millisecond, maxEvents)

	// Insert more events than maxEvents (each must have unique dedup key).
	for i := 0; i < 10; i++ {
		e := makeEvent(fmt.Sprintf("/usr/bin/prog%d", i), "/etc/secret")
		p.HandleEvent(e)
	}

	evts := p.Events()
	if len(evts) != maxEvents {
		t.Fatalf("expected %d events (capped), got %d", maxEvents, len(evts))
	}

	// Oldest events should have been evicted; newest should remain.
	// The last event inserted has Executable "/usr/bin/prog9".
	last := evts[len(evts)-1]
	if last.Executable != "/usr/bin/prog9" {
		t.Errorf("expected newest event executable /usr/bin/prog9, got %s", last.Executable)
	}
}

func TestProcessorDedupCleanup(t *testing.T) {
	eventCh := make(chan Event, 10)
	ttl := 50 * time.Millisecond
	p := NewProcessor(eventCh, ttl, 10000)

	e := makeEvent("/usr/bin/cat", "/etc/passwd")
	p.HandleEvent(e)

	evts := p.Events()
	if len(evts) != 1 {
		t.Fatalf("expected 1 event, got %d", len(evts))
	}

	// Same event within TTL — deduplicated.
	p.HandleEvent(e)
	evts = p.Events()
	if len(evts) != 1 {
		t.Fatalf("expected 1 event (deduped), got %d", len(evts))
	}

	// Wait for TTL to expire, then send again — should go through.
	time.Sleep(ttl + 10*time.Millisecond)
	p.HandleEvent(e)
	evts = p.Events()
	if len(evts) != 2 {
		t.Fatalf("expected 2 events after TTL expiry, got %d", len(evts))
	}
}

func TestProcessorHasUnackedDenies(t *testing.T) {
	eventCh := make(chan Event, 10)
	p := NewProcessor(eventCh, 5*time.Second, 10000)

	if p.HasUnackedDenies() {
		t.Fatal("expected no unacked denies on fresh processor")
	}

	e := Event{
		Type:       FileAccess,
		Executable: "/usr/bin/cat",
		FilePath:   "/etc/passwd",
		Decision:   "denied",
	}
	p.RecordEvent(e)

	if !p.HasUnackedDenies() {
		t.Fatal("expected unacked denies after recording denied event")
	}
}

func TestProcessorRecentDeniedEvents(t *testing.T) {
	eventCh := make(chan Event, 10)
	p := NewProcessor(eventCh, 5*time.Second, 10000)

	// No events yet.
	if got := p.RecentDeniedEvents(5); len(got) != 0 {
		t.Fatalf("expected 0 events, got %d", len(got))
	}

	// Add a mix of denied and allowed events.
	for i, decision := range []string{"denied", "allowed", "denied", "denied", "allowed", "denied"} {
		p.RecordEvent(Event{
			Type:       FileAccess,
			Executable: fmt.Sprintf("/usr/bin/prog%d", i),
			FilePath:   fmt.Sprintf("/etc/file%d", i),
			Decision:   decision,
		})
	}

	got := p.RecentDeniedEvents(3)
	if len(got) != 3 {
		t.Fatalf("expected 3 events, got %d", len(got))
	}
	// Most recent first.
	if got[0].Executable != "/usr/bin/prog5" {
		t.Fatalf("expected most recent denied event first, got %s", got[0].Executable)
	}
}

func TestProcessorSubscribeNotifiesOnRecordAndReview(t *testing.T) {
	eventCh := make(chan Event, 10)
	p := NewProcessor(eventCh, 5*time.Second, 10000)

	ch := p.Subscribe()

	// Record a denied event — should notify.
	recorded, _ := p.RecordEvent(Event{
		Type:       FileAccess,
		Executable: "/usr/bin/cat",
		FilePath:   "/etc/passwd",
		Decision:   "denied",
	})

	select {
	case <-ch:
		// expected
	default:
		t.Fatal("expected notification after RecordEvent")
	}

	// Review the event — should notify again.
	p.ReviewEvent(recorded.ID, "ack", time.Now())

	select {
	case <-ch:
		// expected
	default:
		t.Fatal("expected notification after ReviewEvent")
	}

	// No pending notification after draining.
	select {
	case <-ch:
		t.Fatal("unexpected notification without state change")
	default:
		// expected
	}
}

func TestProcessorNotifyChangedSignalsSubscribers(t *testing.T) {
	eventCh := make(chan Event, 10)
	p := NewProcessor(eventCh, 5*time.Second, 10000)

	ch := p.Subscribe()
	p.NotifyChanged()

	select {
	case <-ch:
		// expected
	default:
		t.Fatal("expected notification after NotifyChanged")
	}
}

func TestProcessorRespondedPromptsPruned(t *testing.T) {
	eventCh := make(chan Event, 10)
	ttl := 50 * time.Millisecond
	p := NewProcessor(eventCh, ttl, 10000)

	e := makeEvent("/usr/bin/vim", "/etc/hosts")
	p.HandleEvent(e)

	prompts := p.PendingPrompts()
	if len(prompts) != 1 {
		t.Fatalf("expected 1 pending prompt, got %d", len(prompts))
	}

	// Respond to the prompt.
	p.RespondToPrompt(prompts[0].ID, "allow")

	// Prompt should still be retrievable immediately.
	_, ok := p.GetPrompt(prompts[0].ID)
	if !ok {
		t.Fatal("prompt should still exist immediately after response")
	}

	// Wait for TTL, then trigger cleanup via a new event.
	time.Sleep(ttl + 10*time.Millisecond)
	e2 := makeEvent("/usr/bin/ls", "/etc/shadow")
	p.HandleEvent(e2)

	// The old responded prompt should have been pruned.
	_, ok = p.GetPrompt(prompts[0].ID)
	if ok {
		t.Error("responded prompt should have been pruned after TTL")
	}
}
