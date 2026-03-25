package procutil

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// ResolveExecutable returns the best available executable path for a process.
// It prefers /proc/<pid>/exe and falls back to PATH lookup using the kernel
// comm field when the process has already exited.
func ResolveExecutable(pid uint32, comm string) string {
	return resolveExecutable(pid, comm, readExecutablePath, exec.LookPath)
}

func resolveExecutable(pid uint32, comm string, readPath func(uint32) string, lookPath func(string) (string, error)) string {
	if readPath != nil {
		if path := strings.TrimSpace(readPath(pid)); path != "" {
			return path
		}
	}

	comm = strings.TrimSpace(comm)
	if comm == "" {
		return ""
	}

	path, err := lookPath(comm)
	if err != nil {
		return ""
	}
	return path
}

func readExecutablePath(pid uint32) string {
	if pid == 0 {
		return ""
	}

	path, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return ""
	}
	return path
}
