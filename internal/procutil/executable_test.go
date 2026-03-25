package procutil

import (
	"errors"
	"testing"
)

func TestResolveExecutablePrefersProcPath(t *testing.T) {
	got := resolveExecutable(42, "cat",
		func(pid uint32) string {
			if pid != 42 {
				t.Fatalf("pid = %d, want 42", pid)
			}
			return "/proc/resolved/cat"
		},
		func(name string) (string, error) {
			t.Fatalf("lookPath should not be called when proc path resolves, got %q", name)
			return "", nil
		},
	)

	if got != "/proc/resolved/cat" {
		t.Fatalf("resolveExecutable() = %q, want %q", got, "/proc/resolved/cat")
	}
}

func TestResolveExecutableFallsBackToLookPath(t *testing.T) {
	got := resolveExecutable(42, "cat",
		func(uint32) string { return "" },
		func(name string) (string, error) {
			if name != "cat" {
				t.Fatalf("name = %q, want %q", name, "cat")
			}
			return "/usr/bin/cat", nil
		},
	)

	if got != "/usr/bin/cat" {
		t.Fatalf("resolveExecutable() = %q, want %q", got, "/usr/bin/cat")
	}
}

func TestResolveExecutableReturnsBlankWhenUnresolvable(t *testing.T) {
	got := resolveExecutable(42, "cat",
		func(uint32) string { return "" },
		func(string) (string, error) { return "", errors.New("not found") },
	)

	if got != "" {
		t.Fatalf("resolveExecutable() = %q, want blank", got)
	}
}
