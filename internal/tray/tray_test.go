package tray

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/victortrac/narc/internal/events"
)

func TestHasDisplayChecksEnvVars(t *testing.T) {
	tests := []struct {
		name    string
		display string
		wayland string
		want    bool
	}{
		{"X11 set", ":0", "", true},
		{"Wayland set", "", "wayland-0", true},
		{"both set", ":0", "wayland-0", true},
		{"neither set", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := hasDisplay(tt.display, tt.wayland)
			if got != tt.want {
				t.Fatalf("hasDisplay(%q, %q) = %v, want %v", tt.display, tt.wayland, got, tt.want)
			}
		})
	}
}

func TestEventSummary(t *testing.T) {
	tests := []struct {
		name  string
		event events.Event
		want  string
	}{
		{
			name: "file access",
			event: events.Event{
				Type:       events.FileAccess,
				Executable: "/usr/bin/cat",
				FilePath:   "/etc/shadow",
			},
			want: "cat → denied access to /etc/shadow",
		},
		{
			name: "network connect with host",
			event: events.Event{
				Type:            events.NetworkConnect,
				Executable:      "/usr/bin/curl",
				DestinationHost: "evil.com",
				DestinationPort: 443,
			},
			want: "curl → denied connection to evil.com:443",
		},
		{
			name: "network connect IP only",
			event: events.Event{
				Type:            events.NetworkConnect,
				Executable:      "/usr/bin/curl",
				DestinationIP:   "203.0.113.5",
				DestinationPort: 80,
			},
			want: "curl → denied connection to 203.0.113.5:80",
		},
		{
			name: "uses comm when no executable",
			event: events.Event{
				Type:     events.FileAccess,
				Comm:     "myproc",
				FilePath: "/etc/passwd",
			},
			want: "myproc → denied access to /etc/passwd",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := eventSummary(tt.event)
			if got != tt.want {
				t.Fatalf("eventSummary() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestTruncatePath(t *testing.T) {
	tests := []struct {
		name string
		path string
		home string
		want string
	}{
		{"short path unchanged", "/etc/shadow", "/home/user", "/etc/shadow"},
		{"home dir exact replaced with tilde", "/home/user", "/home/user", "~"},
		{"home dir replaced with tilde", "/home/user/.ssh/id_ed25519", "/home/user", "~/.ssh/id_ed25519"},
		{"sibling home prefix not replaced", "/home/user2/.ssh/id_ed25519", "/home/user", "/home/user2/.ssh/id_ed25519"},
		{"long path truncated", "/opt/data/very/deeply/nested/directory/structure/credentials.json", "", "…/structure/credentials.json"},
		{"long home path replaced and truncated", "/home/user/very/deeply/nested/directory/structure/credentials.json", "/home/user", "…/structure/credentials.json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := truncatePath(tt.path, tt.home)
			if got != tt.want {
				t.Fatalf("truncatePath(%q, %q) = %q, want %q", tt.path, tt.home, got, tt.want)
			}
		})
	}
}

func TestEnforcementMenuTitle(t *testing.T) {
	tests := []struct {
		name   string
		paused bool
		want   string
	}{
		{name: "running", paused: false, want: "Pause Enforcement"},
		{name: "paused", paused: true, want: "Resume Enforcement"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := enforcementMenuTitle(tt.paused); got != tt.want {
				t.Fatalf("enforcementMenuTitle(%v) = %q, want %q", tt.paused, got, tt.want)
			}
		})
	}
}

func TestTrayIconState(t *testing.T) {
	tests := []struct {
		name            string
		hasUnackedDenies bool
		paused          bool
		want            trayIconState
	}{
		{name: "alert wins", hasUnackedDenies: true, paused: true, want: trayIconAlert},
		{name: "paused", paused: true, want: trayIconPaused},
		{name: "neutral", want: trayIconNeutral},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := currentTrayIconState(tt.hasUnackedDenies, tt.paused); got != tt.want {
				t.Fatalf("currentTrayIconState(%v, %v) = %v, want %v", tt.hasUnackedDenies, tt.paused, got, tt.want)
			}
		})
	}
}

func TestRunUpdateLoopHandlesClosedChangeChannelWithoutSpinning(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch := make(chan struct{})
	close(ch)

	var calls atomic.Int32
	done := make(chan struct{})
	go func() {
		runUpdateLoop(ctx, ch, func() {
			calls.Add(1)
		})
		close(done)
	}()

	time.Sleep(30 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("runUpdateLoop did not exit after context cancellation")
	}

	if got := calls.Load(); got != 1 {
		t.Fatalf("update calls = %d, want 1 (closed channel must not spin)", got)
	}
}
