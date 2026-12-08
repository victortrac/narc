package procutil

import (
	"errors"
	"os"
	"runtime"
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

func TestResolveExecutableStrictReturnsProcPath(t *testing.T) {
	got := resolveExecutableStrict(42, func(pid uint32) string {
		if pid != 42 {
			t.Fatalf("pid = %d, want 42", pid)
		}
		return " /usr/bin/python3 \n"
	})
	if got != "/usr/bin/python3" {
		t.Fatalf("resolveExecutableStrict() = %q, want %q", got, "/usr/bin/python3")
	}
}

func TestResolveExecutableStrictDoesNotFallbackWhenUnreadable(t *testing.T) {
	got := resolveExecutableStrict(42, func(uint32) string { return "" })
	if got != "" {
		t.Fatalf("resolveExecutableStrict() = %q, want blank", got)
	}

	if got := resolveExecutableStrict(42, nil); got != "" {
		t.Fatalf("resolveExecutableStrict(nil) = %q, want blank", got)
	}

	if got := ResolveExecutableStrict(0); got != "" {
		t.Fatalf("ResolveExecutableStrict(0) = %q, want blank", got)
	}
}

func TestResolveExecutableStrictCurrentProcess(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux /proc/<pid>/exe check only")
	}
	got := ResolveExecutableStrict(uint32(os.Getpid()))
	if got == "" {
		t.Fatal("ResolveExecutableStrict(self) returned empty path")
	}
}

func TestLookupCommPath(t *testing.T) {
	got := lookupCommPath("  sh ", func(name string) (string, error) {
		if name != "sh" {
			t.Fatalf("lookup name = %q, want sh", name)
		}
		return "/bin/sh", nil
	})
	if got != "/bin/sh" {
		t.Fatalf("lookupCommPath() = %q, want /bin/sh", got)
	}
	if empty := LookupCommPath("   "); empty != "" {
		t.Fatalf("LookupCommPath(blank) = %q, want empty", empty)
	}
}
