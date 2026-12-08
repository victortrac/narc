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

	// Wait for TTL, then trigger cleanup via a new event once the sweep interval elapses.
	time.Sleep(ttl + 10*time.Millisecond)
	p.mu.Lock()
	p.lastSweep = time.Now().Add(-sweepInterval - time.Second)
	p.mu.Unlock()
	e2 := makeEvent("/usr/bin/ls", "/etc/shadow")
	p.HandleEvent(e2)

	// The old responded prompt should have been pruned.
	_, ok = p.GetPrompt(prompts[0].ID)
	if ok {
		t.Error("responded prompt should have been pruned after TTL")
	}
}

func TestProcessorSweepThrottledAndTriggeredByThreshold(t *testing.T) {
	eventCh := make(chan Event, 10)
	ttl := 10 * time.Millisecond
	p := NewProcessor(eventCh, ttl, 100)

	// Insert an expired dedup entry manually to observe whether sweep runs.
	expiredKey := eventDedupKey{resource: "expired-key"}
	p.mu.Lock()
	p.dedup[expiredKey] = time.Now().Add(-time.Second)
	p.mu.Unlock()

	// Recording a single event within sweepInterval with small maps must NOT sweep.
	p.RecordEvent(makeEvent("/usr/bin/cat", "/etc/passwd"))
	p.mu.RLock()
	_, stillPresent := p.dedup[expiredKey]
	p.mu.RUnlock()
	if !stillPresent {
		t.Fatal("expected sweep to be skipped within sweepInterval when maps are small")
	}

	// Exceeding sweepMapThreshold triggers a sweep immediately.
	p.mu.Lock()
	for i := 0; i <= sweepMapThreshold; i++ {
		p.dedup[eventDedupKey{pid: uint32(i + 1), resource: "expired"}] = time.Now().Add(-time.Second)
	}
	p.mu.Unlock()

	p.RecordEvent(makeEvent("/usr/bin/ls", "/etc/passwd"))
	p.mu.RLock()
	_, stillPresent = p.dedup[expiredKey]
	dedupLen := len(p.dedup)
	p.mu.RUnlock()
	if stillPresent || dedupLen > 2 {
		t.Fatalf("expected threshold sweep to prune expired entries, stillPresent=%v len=%d", stillPresent, dedupLen)
	}
}

func TestProcessorEventLogCompactsAndClearsSlots(t *testing.T) {
	eventCh := make(chan Event, 10)
	p := NewProcessor(eventCh, 5*time.Second, 3)

	for i := 0; i < 6; i++ {
		e := makeEvent(fmt.Sprintf("/usr/bin/p%d", i), "/etc/secret")
		e.ProviderTags = []string{"aws"}
		p.RecordEvent(e)
	}

	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.eventLog) != 3 {
		t.Fatalf("len(eventLog) = %d, want 3", len(p.eventLog))
	}
	if p.eventLog[0].Executable != "/usr/bin/p3" || p.eventLog[2].Executable != "/usr/bin/p5" {
		t.Fatalf("unexpected retained executables: %s .. %s", p.eventLog[0].Executable, p.eventLog[2].Executable)
	}
	if cap(p.eventLog) > 3 {
		full := p.eventLog[:cap(p.eventLog)]
		if full[3].ID != "" || full[3].ProviderTags != nil {
			t.Fatalf("expected evicted backing slot to be zeroed, got %+v", full[3])
		}
	}
}

func TestProcessorRespondToPromptAtomicClearsNeedsReviewAndNotifies(t *testing.T) {
	p := NewProcessor(make(chan Event, 10), 5*time.Second, 100)
	sub := p.Subscribe()

	recorded, ok := p.RecordEvent(makeEvent("/usr/bin/vim", "/etc/hosts"))
	if !ok || !recorded.NeedsReview {
		t.Fatalf("expected recorded denied event needing review, got (%+v, %v)", recorded, ok)
	}
	// Drain initial RecordEvent notification.
	<-sub

	if !p.RespondToPrompt(recorded.ID, "allowed") {
		t.Fatal("expected first RespondToPrompt to succeed")
	}
	select {
	case <-sub:
	default:
		t.Fatal("expected RespondToPrompt to notify subscribers")
	}

	// NeedsReview must be cleared on eventLog and prompt.
	ev, found := p.GetEvent(recorded.ID)
	if !found || ev.NeedsReview || ev.Decision != "allowed" {
		t.Fatalf("unexpected event after RespondToPrompt: (%+v, %v)", ev, found)
	}
	if p.HasUnackedDenies() {
		t.Fatal("expected HasUnackedDenies=false after RespondToPrompt")
	}

	// Second RespondToPrompt must fail atomically and not overwrite decision.
	if p.RespondToPrompt(recorded.ID, "denied") {
		t.Fatal("expected second RespondToPrompt on already-responded prompt to return false")
	}
	ev, _ = p.GetEvent(recorded.ID)
	if ev.Decision != "allowed" {
		t.Fatalf("expected decision to stay 'allowed', got %q", ev.Decision)
	}
}

func TestProcessorEvictsOrphanedPromptsWithEventLog(t *testing.T) {
	p := NewProcessor(make(chan Event, 10), 5*time.Second, 5)

	ids := make([]string, 0, 10)
	for i := 0; i < 10; i++ {
		e := makeEvent(fmt.Sprintf("/usr/bin/prog%d", i), "/etc/secret")
		rec, ok := p.RecordEvent(e)
		if !ok {
			t.Fatalf("RecordEvent(%d) unexpectedly deduplicated", i)
		}
		ids = append(ids, rec.ID)
	}

	p.mu.RLock()
	promptCount := len(p.prompts)
	p.mu.RUnlock()
	if promptCount != 5 {
		t.Fatalf("expected prompts map evicted to 5, got %d", promptCount)
	}
	for i := 0; i < 5; i++ {
		if _, ok := p.GetPrompt(ids[i]); ok {
			t.Errorf("expected evicted event %d prompt to be removed", i)
		}
	}
	for i := 5; i < 10; i++ {
		if _, ok := p.GetPrompt(ids[i]); !ok {
			t.Errorf("expected retained event %d prompt to remain", i)
		}
	}
}

func TestProcessorDedupKeyFieldsAndIPv6Normalization(t *testing.T) {
	p := NewProcessor(make(chan Event, 10), 5*time.Second, 100)

	base := makeEvent("/usr/bin/cat", "/etc/secret")
	if _, ok := p.RecordEvent(base); !ok {
		t.Fatal("expected base event recorded")
	}

	// Different PID -> not deduplicated.
	diffPID := base
	diffPID.PID = 9999
	if _, ok := p.RecordEvent(diffPID); !ok {
		t.Fatal("expected event with different PID not to be deduplicated")
	}

	// Different UID -> not deduplicated.
	diffUID := base
	diffUID.UID = 0
	if _, ok := p.RecordEvent(diffUID); !ok {
		t.Fatal("expected event with different UID not to be deduplicated")
	}

	// Different Tainted -> not deduplicated.
	diffTainted := base
	diffTainted.Tainted = true
	if _, ok := p.RecordEvent(diffTainted); !ok {
		t.Fatal("expected event with different Tainted not to be deduplicated")
	}

	// Different NeedsReview (pre-reviewed vs unreviewed deny) -> not deduplicated.
	reviewed := base
	reviewed.ReviewAction = "silence"
	if _, ok := p.RecordEvent(reviewed); !ok {
		t.Fatal("expected event with different NeedsReview not to be deduplicated")
	}

	// Case-insensitive decision -> deduplicated.
	upperDecision := base
	upperDecision.Decision = "DENIED"
	if _, ok := p.RecordEvent(upperDecision); ok {
		t.Fatal("expected DENIED to deduplicate with denied")
	}

	// IPv6 DestinationHost bracketed & canonicalized.
	v6a := makeNetworkEvent("/usr/bin/curl", "", 443)
	v6a.DestinationHost = "2001:0db8::1"
	if _, ok := p.RecordEvent(v6a); !ok {
		t.Fatal("expected first IPv6 event recorded")
	}
	v6b := v6a
	v6b.DestinationHost = "[2001:db8::1]"
	if _, ok := p.RecordEvent(v6b); ok {
		t.Fatal("expected equivalent IPv6 DestinationHost forms to deduplicate")
	}
	if gotHost, gotPort := dedupResource(v6a); gotHost != "[2001:db8::1]" || gotPort != 443 {
		t.Fatalf("dedupResource(v6) = (%q, %d), want ([2001:db8::1], 443)", gotHost, gotPort)
	}
}

func TestProcessorDeepCopiesAndUnsubscribe(t *testing.T) {
	p := NewProcessor(make(chan Event, 10), 5*time.Second, 100)

	sub := p.Subscribe()
	p.Unsubscribe(sub)

	tags := []string{"aws"}
	reviewedAt := time.Unix(1710000000, 0).UTC()
	e := makeEvent("/usr/bin/curl", "/home/alice/.aws/credentials")
	e.ProviderTags = tags
	e.ReviewedAt = &reviewedAt

	rec, ok := p.RecordEvent(e)
	if !ok {
		t.Fatal("expected event recorded")
	}

	// Unsubscribed channel must not receive notifications.
	select {
	case <-sub:
		t.Fatal("expected no notification after Unsubscribe")
	default:
	}

	// Mutate caller input and returned event; stored event must be unaffected.
	tags[0] = "mutated"
	reviewedAt = reviewedAt.Add(time.Hour)
	rec.ProviderTags[0] = "mutated-return"
	*rec.ReviewedAt = reviewedAt

	stored, found := p.GetEvent(rec.ID)
	if !found {
		t.Fatal("expected stored event")
	}
	if stored.ProviderTags[0] != "aws" {
		t.Fatalf("expected stored ProviderTags[0]=aws, got %q", stored.ProviderTags[0])
	}
	if !stored.ReviewedAt.Equal(time.Unix(1710000000, 0).UTC()) {
		t.Fatalf("expected stored ReviewedAt unchanged, got %v", stored.ReviewedAt)
	}
}

func TestProcessorRingBufferEventsWindowAndUnackedCount(t *testing.T) {
	p := NewProcessor(make(chan Event, 10), 5*time.Second, 3)

	// Record 2 denied events (unackedCount = 2) and 3 allowed events, wrapping the 3-slot ring buffer.
	e1, _ := p.RecordEvent(Event{Type: FileAccess, PID: 1, Executable: "/bin/a", FilePath: "/f1", Decision: "denied"})
	e2, _ := p.RecordEvent(Event{Type: FileAccess, PID: 2, Executable: "/bin/b", FilePath: "/f2", Decision: "denied"})
	if !p.HasUnackedDenies() {
		t.Fatal("expected HasUnackedDenies() = true")
	}

	// Evict e1 by recording e3 and e4 (ring holds e2, e3, e4).
	p.RecordEvent(Event{Type: FileAccess, PID: 3, Executable: "/bin/c", FilePath: "/f3", Decision: "allowed"})
	p.RecordEvent(Event{Type: FileAccess, PID: 4, Executable: "/bin/d", FilePath: "/f4", Decision: "allowed"})
	if !p.HasUnackedDenies() {
		t.Fatal("expected HasUnackedDenies() = true while e2 is still in ring")
	}

	// Verify EventsWindow returns chronological slice of most recent events.
	win := p.EventsWindow(2)
	if len(win) != 2 || win[0].FilePath != "/f3" || win[1].FilePath != "/f4" {
		t.Fatalf("EventsWindow(2) = %+v, want [/f3, /f4]", win)
	}
	all := p.EventsWindow(0)
	if len(all) != 3 || all[0].ID != e2.ID || all[1].FilePath != "/f3" || all[2].FilePath != "/f4" {
		t.Fatalf("EventsWindow(0) = %+v, want [e2, /f3, /f4]", all)
	}
	if _, found := p.GetEvent(e1.ID); found {
		t.Fatal("expected evicted e1 not found")
	}

	// Review e2 -> unackedCount drops to 0.
	if _, ok := p.ReviewEvent(e2.ID, "ack", time.Now()); !ok {
		t.Fatal("expected ReviewEvent(e2) to succeed")
	}
	if p.HasUnackedDenies() {
		t.Fatal("expected HasUnackedDenies() = false after reviewing e2")
	}
}
