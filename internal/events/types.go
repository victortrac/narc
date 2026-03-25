package events

import "time"

type EventType int

const (
	FileAccess EventType = iota + 1
	FileCreate
	NetworkConnect
)

type Event struct {
	ID              string     `json:"id"`
	Type            EventType  `json:"type"`
	Timestamp       time.Time  `json:"timestamp"`
	PID             uint32     `json:"pid"`
	TGID            uint32     `json:"tgid"`
	UID             uint32     `json:"uid"`
	Username        string     `json:"username,omitempty"`
	UserKind        string     `json:"user_kind,omitempty"`
	Comm            string     `json:"comm"`
	Executable      string     `json:"executable"`
	Dev             uint32     `json:"dev"`
	Inode           uint64     `json:"inode"`
	FilePath        string     `json:"file_path"`
	DestinationHost string     `json:"destination_host,omitempty"`
	DestinationIP   string     `json:"destination_ip,omitempty"`
	DestinationPort uint16     `json:"destination_port,omitempty"`
	Tainted         bool       `json:"tainted"`
	ProviderTags    []string   `json:"provider_tags,omitempty"`
	TaintReason     string     `json:"taint_reason,omitempty"`
	Decision        string     `json:"decision"` // "pending", "allowed", "denied"
	NeedsReview     bool       `json:"needs_review"`
	ReviewedAt      *time.Time `json:"reviewed_at,omitempty"`
	ReviewAction    string     `json:"review_action,omitempty"`
}

type Prompt struct {
	ID        string    `json:"id"`
	Event     Event     `json:"event"`
	CreatedAt time.Time `json:"created_at"`
	Responded bool      `json:"responded"`
}
