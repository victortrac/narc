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

const (
	sweepInterval     = 30 * time.Second
	sweepMapThreshold = 1024
)

type eventDedupKey struct {
	eventType   EventType
	pid         uint32
	uid         uint32
	tainted     bool
	needsReview bool
	executable  string
	resource    string
	port        uint16
	decision    string
}

// Processor receives raw events and manages the pending prompt queue.
type Processor struct {
	eventCh              chan Event
	promptCh             chan Prompt
	mu                   sync.RWMutex
	prompts              map[string]*Prompt
	dedup                map[eventDedupKey]time.Time
	dedupTTL             time.Duration
	lastSweep            time.Time
	dedupSweepThreshold  int
	promptSweepThreshold int
	eventLog             []Event
	eventHead            int
	maxEvents            int
	unackedCount         int
	subscribers          []chan struct{}
}

// NewProcessor creates a new Processor. eventCh is the source of raw events.
// maxEvents caps the event log size; oldest events are evicted when full.
func NewProcessor(eventCh chan Event, dedupTTL time.Duration, maxEvents int) *Processor {
	if maxEvents <= 0 {
		maxEvents = 10000
	}
	return &Processor{
		eventCh:              eventCh,
		promptCh:             make(chan Prompt, 100),
		prompts:              make(map[string]*Prompt),
		dedup:                make(map[eventDedupKey]time.Time),
		dedupTTL:             dedupTTL,
		lastSweep:            time.Now(),
		dedupSweepThreshold:  sweepMapThreshold,
		promptSweepThreshold: sweepMapThreshold,
		maxEvents:            maxEvents,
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

// Unsubscribe removes a subscriber channel previously returned by Subscribe.
func (p *Processor) Unsubscribe(ch <-chan struct{}) {
	if p == nil || ch == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, sub := range p.subscribers {
		if sub == ch {
			copy(p.subscribers[i:], p.subscribers[i+1:])
			p.subscribers[len(p.subscribers)-1] = nil
			p.subscribers = p.subscribers[:len(p.subscribers)-1]
			return
		}
	}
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
	now := time.Now()
	e.Timestamp = now

	if e.Decision == "" {
		e.Decision = "pending"
	}
	if strings.EqualFold(e.Decision, "denied") {
		e.NeedsReview = e.ReviewedAt == nil && strings.TrimSpace(e.ReviewAction) == ""
	} else {
		e.NeedsReview = false
	}

	decisionKey := strings.ToLower(strings.TrimSpace(e.Decision))
	res, port := dedupResource(e)
	dedupKey := eventDedupKey{
		eventType:   e.Type,
		pid:         e.PID,
		uid:         e.UID,
		tainted:     e.Tainted,
		needsReview: e.NeedsReview,
		executable:  e.Executable,
		resource:    res,
		port:        port,
		decision:    decisionKey,
	}

	// Fast-path dedup check under RLock to avoid cloning and crypto/rand ID generation on duplicates.
	p.mu.RLock()
	if last, seen := p.dedup[dedupKey]; seen && now.Sub(last) < p.dedupTTL {
		p.mu.RUnlock()
		return Event{}, false
	}
	p.mu.RUnlock()

	e = cloneEvent(e)
	e.ID = generateEventID()

	p.mu.Lock()
	defer p.mu.Unlock()

	if last, seen := p.dedup[dedupKey]; seen && now.Sub(last) < p.dedupTTL {
		return Event{}, false
	}
	p.dedup[dedupKey] = now

	if len(p.eventLog) < p.maxEvents {
		p.eventLog = append(p.eventLog, e)
	} else {
		evicted := p.eventLog[p.eventHead]
		delete(p.prompts, evicted.ID)
		if evicted.NeedsReview {
			p.unackedCount--
		}
		p.eventLog[p.eventHead] = e
		p.eventHead = (p.eventHead + 1) % p.maxEvents
	}
	if e.NeedsReview {
		p.unackedCount++
	}

	if now.Sub(p.lastSweep) >= sweepInterval ||
		len(p.dedup) > p.dedupSweepThreshold ||
		len(p.prompts) > p.promptSweepThreshold {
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
		p.lastSweep = now
		p.dedupSweepThreshold = max(sweepMapThreshold, len(p.dedup)*2)
		p.promptSweepThreshold = max(sweepMapThreshold, len(p.prompts)*2)
	}

	if !e.NeedsReview {
		p.notifySubscribers()
		return cloneEvent(e), true
	}

	prompt := &Prompt{
		ID:        e.ID,
		Event:     cloneEvent(e),
		CreatedAt: now,
		Responded: false,
	}
	p.prompts[prompt.ID] = prompt

	select {
	case p.promptCh <- clonePrompt(*prompt):
	default:
	}

	p.notifySubscribers()
	return cloneEvent(e), true
}

func dedupResource(e Event) (string, uint16) {
	switch e.Type {
	case NetworkConnect:
		host := strings.TrimSpace(e.DestinationHost)
		if host == "" {
			host = strings.TrimSpace(e.DestinationIP)
		}
		if host != "" {
			unbracketed := strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
			if parsed := net.ParseIP(unbracketed); parsed != nil {
				if ip4 := parsed.To4(); ip4 != nil {
					host = ip4.String()
				} else {
					host = "[" + parsed.String() + "]"
				}
			} else {
				host = strings.TrimSuffix(strings.ToLower(host), ".")
			}
		}
		return host, e.DestinationPort
	case FileCreate, FileAccess:
		fallthrough
	default:
		return e.FilePath, 0
	}
}

func (p *Processor) eventAtLocked(logicalIdx int) *Event {
	return &p.eventLog[(p.eventHead+logicalIdx)%len(p.eventLog)]
}

// RespondToPrompt atomically marks an open prompt as responded with the given decision.
// Returns false if the prompt is not found or has already been responded to.
func (p *Processor) RespondToPrompt(promptID string, decision string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	pr, ok := p.prompts[promptID]
	if !ok || pr.Responded {
		return false
	}
	pr.Responded = true
	pr.Event.Decision = decision
	pr.Event.NeedsReview = false
	for i := len(p.eventLog) - 1; i >= 0; i-- {
		ev := p.eventAtLocked(i)
		if ev.ID == pr.Event.ID {
			if ev.NeedsReview {
				p.unackedCount--
			}
			ev.Decision = decision
			ev.NeedsReview = false
			break
		}
	}
	p.notifySubscribers()
	return true
}

// ReviewEvent marks a denied event as reviewed and removes it from the open review queue.
func (p *Processor) ReviewEvent(eventID string, action string, reviewedAt time.Time) (Event, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	for i := len(p.eventLog) - 1; i >= 0; i-- {
		ev := p.eventAtLocked(i)
		if ev.ID != eventID {
			continue
		}
		if ev.NeedsReview {
			p.unackedCount--
		}
		ev.NeedsReview = false
		ev.ReviewAction = action
		reviewedCopy := reviewedAt
		ev.ReviewedAt = &reviewedCopy

		if pr, ok := p.prompts[eventID]; ok {
			pr.Responded = true
			pr.Event = cloneEvent(*ev)
		}

		p.notifySubscribers()
		return cloneEvent(*ev), true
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
	return clonePrompt(*pr), true
}

// GetEvent retrieves a recorded event by ID.
func (p *Processor) GetEvent(id string) (Event, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	for i := len(p.eventLog) - 1; i >= 0; i-- {
		ev := p.eventAtLocked(i)
		if ev.ID == id {
			return cloneEvent(*ev), true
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
			pending = append(pending, clonePrompt(*pr))
		}
	}
	return pending
}

// Events returns a copy of the event log.
func (p *Processor) Events() []Event {
	return p.EventsWindow(0)
}

// EventsWindow returns up to limit of the most recent events in chronological order.
// If limit <= 0 or limit >= log size, all recorded events are returned.
func (p *Processor) EventsWindow(limit int) []Event {
	p.mu.RLock()
	defer p.mu.RUnlock()

	n := len(p.eventLog)
	start := 0
	if limit > 0 && limit < n {
		start = n - limit
	}
	result := make([]Event, n-start)
	for i := start; i < n; i++ {
		result[i-start] = cloneEvent(*p.eventAtLocked(i))
	}
	return result
}

// HasUnackedDenies returns true if any event in the log is denied and still needs review.
func (p *Processor) HasUnackedDenies() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()

	return p.unackedCount > 0
}

// RecentDeniedEvents returns the n most recent denied events, most recent first.
func (p *Processor) RecentDeniedEvents(n int) []Event {
	p.mu.RLock()
	defer p.mu.RUnlock()

	var result []Event
	for i := len(p.eventLog) - 1; i >= 0 && len(result) < n; i-- {
		ev := p.eventAtLocked(i)
		if strings.EqualFold(ev.Decision, "denied") {
			result = append(result, cloneEvent(*ev))
		}
	}
	return result
}

func cloneEvent(e Event) Event {
	if len(e.ProviderTags) > 0 {
		tags := make([]string, len(e.ProviderTags))
		copy(tags, e.ProviderTags)
		e.ProviderTags = tags
	} else if e.ProviderTags != nil {
		e.ProviderTags = []string{}
	}
	if e.ReviewedAt != nil {
		t := *e.ReviewedAt
		e.ReviewedAt = &t
	}
	return e
}

func clonePrompt(pr Prompt) Prompt {
	pr.Event = cloneEvent(pr.Event)
	return pr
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
