package taint

import "time"

// LiveProcess describes a currently tainted process for the active boot.
type LiveProcess struct {
	PID           uint32    `json:"pid"`
	UID           uint32    `json:"uid"`
	Username      string    `json:"username,omitempty"`
	UserKind      string    `json:"user_kind,omitempty"`
	Executable    string    `json:"executable"`
	ProviderTags  []string  `json:"provider_tags,omitempty"`
	TaintReason   string    `json:"taint_reason"`
	FirstSeenAt   time.Time `json:"first_seen_at"`
	LastUpdatedAt time.Time `json:"last_updated_at"`
}

// HistoricalProcess preserves taint history across daemon restarts and boots.
type HistoricalProcess struct {
	PID           uint32    `json:"pid"`
	UID           uint32    `json:"uid"`
	Username      string    `json:"username,omitempty"`
	UserKind      string    `json:"user_kind,omitempty"`
	Executable    string    `json:"executable"`
	ProviderTags  []string  `json:"provider_tags,omitempty"`
	TaintReason   string    `json:"taint_reason"`
	FirstSeenAt   time.Time `json:"first_seen_at"`
	LastUpdatedAt time.Time `json:"last_updated_at"`
}

// DerivedFile represents a file created by a tainted process.
type DerivedFile struct {
	Path              string    `json:"path"`
	ProviderTags      []string  `json:"provider_tags,omitempty"`
	CreatedByPID      uint32    `json:"created_by_pid"`
	CreatedByUID      uint32    `json:"created_by_uid"`
	CreatedByUsername string    `json:"created_by_username,omitempty"`
	CreatedByUserKind string    `json:"created_by_user_kind,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	TaintReason       string    `json:"taint_reason"`
}

// State is the durable taint snapshot persisted to disk.
type State struct {
	BootID              string                 `json:"boot_id"`
	LiveProcesses       map[uint32]LiveProcess `json:"live_processes"`
	HistoricalProcesses []HistoricalProcess    `json:"historical_processes,omitempty"`
	DerivedFiles        map[string]DerivedFile `json:"derived_files"`
}
