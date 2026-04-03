package events

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// Processor receives raw events and manages the pending prompt queue.
type Processor struct {
	eventCh     chan Event
	promptCh    chan Prompt
	mu          sync.RWMutex
	prompts     map[string]*Prompt
	dedup       map[string]time.Time
	dedupTTL    time.Duration
	eventLog    []Event
	maxEvents   int
	subscribers []chan struct{}
}

// NewProcessor creates a new Processor. eventCh is the source of raw events.
// maxEvents caps the event log size; oldest events are evicted when full.
func NewProcessor(eventCh chan Event, dedupTTL time.Duration, maxEvents int) *Processor {
	if maxEvents <= 0 {
		maxEvents = 10000
	}
	return &Processor{
		eventCh:   eventCh,
		promptCh:  make(chan Prompt, 100),
		prompts:   make(map[string]*Prompt),
		dedup:     make(map[string]time.Time),
		dedupTTL:  dedupTTL,
		maxEvents: maxEvents,
	}
}

// Prompts returns the channel on which new Prompts are published.
func (p *Processor) Prompts() <-chan Prompt {
	return p.promptCh
}

// Subscribe returns a channel that receives a signal whenever the event log changes
// (new event recorded or event reviewed). The channel is buffered with capacity 1
// so slow consumers won't block the processor — they just coalesce notifications.
func (p *Processor) Subscribe() <-chan struct{} {
	ch := make(chan struct{}, 1)
	p.mu.Lock()
	p.subscribers = append(p.subscribers, ch)
	p.mu.Unlock()
	return ch
}

// NotifyChanged signals subscribers that related observable state has changed.
func (p *Processor) NotifyChanged() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.notifySubscribers()
}

// notifySubscribers sends a non-blocking signal to all subscriber channels.
// Must be called while p.mu is held.
func (p *Processor) notifySubscribers() {
	for _, ch := range p.subscribers {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// HandleEvent processes a single event: deduplicates, logs, and enqueues a prompt.
func (p *Processor) HandleEvent(e Event) {
	p.RecordEvent(e)
}

// RecordEvent processes a single event and appends it to the event log.
// Denied events that still need review create review prompts; other events do not.
// The returned Event contains the assigned ID, timestamp, and normalized decision.
func (p *Processor) RecordEvent(e Event) (Event, bool) {
	e.Timestamp = time.Now()

	decisionKey := e.Decision
	if decisionKey == "" {
		decisionKey = "pending"
	}
	dedupKey := fmt.Sprintf("%d|%s|%s|%s", e.Type, e.Executable, dedupResource(e), decisionKey)

	p.mu.Lock()
	defer p.mu.Unlock()

	if last, seen := p.dedup[dedupKey]; seen && time.Since(last) < p.dedupTTL {
		return Event{}, false
	}
	p.dedup[dedupKey] = time.Now()

	e.ID = generateEventID()
	if e.Decision == "" {
		e.Decision = "pending"
	}
	if strings.EqualFold(e.Decision, "denied") {
		e.NeedsReview = e.ReviewedAt == nil && strings.TrimSpace(e.ReviewAction) == ""
	} else {
		e.NeedsReview = false
	}

	p.eventLog = append(p.eventLog, e)
	if len(p.eventLog) > p.maxEvents {
		excess := len(p.eventLog) - p.maxEvents
		p.eventLog = p.eventLog[excess:]
	}

	now := time.Now()
	for k, ts := range p.dedup {
		if now.Sub(ts) >= p.dedupTTL {
			delete(p.dedup, k)
		}
	}

	for id, pr := range p.prompts {
		if pr.Responded && now.Sub(pr.CreatedAt) >= p.dedupTTL {
			delete(p.prompts, id)
		}
	}

	if !e.NeedsReview {
		p.notifySubscribers()
		return e, true
	}

	prompt := &Prompt{
		ID:        e.ID,
		Event:     e,
		CreatedAt: time.Now(),
		Responded: false,
	}
	p.prompts[prompt.ID] = prompt

	select {
	case p.promptCh <- *prompt:
	default:
	}

	p.notifySubscribers()
	return e, true
}

func dedupResource(e Event) string {
	switch e.Type {
	case NetworkConnect:
		host := e.DestinationHost
		if host == "" {
			host = e.DestinationIP
			if parsed := net.ParseIP(host); parsed != nil && parsed.To4() == nil {
				host = "[" + parsed.String() + "]"
			}
		}
		return fmt.Sprintf("%s:%d", host, e.DestinationPort)
	case FileCreate, FileAccess:
		fallthrough
	default:
		return e.FilePath
	}
}

// RespondToPrompt marks a prompt as responded with the given decision.
// Returns false if the prompt is not found.
func (p *Processor) RespondToPrompt(promptID string, decision string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	pr, ok := p.prompts[promptID]
	if !ok {
		return false
	}
	pr.Responded = true
	pr.Event.Decision = decision
	for i := range p.eventLog {
		if p.eventLog[i].ID == pr.Event.ID {
			p.eventLog[i].Decision = decision
			break
		}
	}
	return true
}

// ReviewEvent marks a denied event as reviewed and removes it from the open review queue.
func (p *Processor) ReviewEvent(eventID string, action string, reviewedAt time.Time) (Event, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	for i := range p.eventLog {
		if p.eventLog[i].ID != eventID {
			continue
		}
		p.eventLog[i].NeedsReview = false
		p.eventLog[i].ReviewAction = action
		reviewedCopy := reviewedAt
		p.eventLog[i].ReviewedAt = &reviewedCopy

		if pr, ok := p.prompts[eventID]; ok {
			pr.Responded = true
			pr.Event = p.eventLog[i]
		}

		p.notifySubscribers()
		return p.eventLog[i], true
	}

	return Event{}, false
}

// GetPrompt retrieves a prompt by ID.
func (p *Processor) GetPrompt(id string) (Prompt, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	pr, ok := p.prompts[id]
	if !ok {
		return Prompt{}, false
	}
	return *pr, true
}

// GetEvent retrieves a recorded event by ID.
func (p *Processor) GetEvent(id string) (Event, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	for i := len(p.eventLog) - 1; i >= 0; i-- {
		if p.eventLog[i].ID == id {
			return p.eventLog[i], true
		}
	}
	return Event{}, false
}

// PendingPrompts returns all prompts that have not yet been responded to.
func (p *Processor) PendingPrompts() []Prompt {
	p.mu.RLock()
	defer p.mu.RUnlock()

	var pending []Prompt
	for _, pr := range p.prompts {
		if !pr.Responded {
			pending = append(pending, *pr)
		}
	}
	return pending
}

// Events returns a copy of the event log.
func (p *Processor) Events() []Event {
	p.mu.RLock()
	defer p.mu.RUnlock()

	result := make([]Event, len(p.eventLog))
	copy(result, p.eventLog)
	return result
}

// HasUnackedDenies returns true if any event in the log is denied and still needs review.
func (p *Processor) HasUnackedDenies() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()

	for i := range p.eventLog {
		if p.eventLog[i].NeedsReview {
			return true
		}
	}
	return false
}

// RecentDeniedEvents returns the n most recent denied events, most recent first.
func (p *Processor) RecentDeniedEvents(n int) []Event {
	p.mu.RLock()
	defer p.mu.RUnlock()

	var result []Event
	for i := len(p.eventLog) - 1; i >= 0 && len(result) < n; i-- {
		if strings.EqualFold(p.eventLog[i].Decision, "denied") {
			result = append(result, p.eventLog[i])
		}
	}
	return result
}

// generateEventID returns a random 8-byte hex-encoded string.
func generateEventID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		// Fallback: use timestamp nanoseconds in hex
		return fmt.Sprintf("%016x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
