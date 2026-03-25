package tray

import (
	"testing"

	"github.com/victortrac/auditor/internal/events"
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
		{"home dir replaced with tilde", "/home/user/.ssh/id_ed25519", "/home/user", "~/.ssh/id_ed25519"},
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
