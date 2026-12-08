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

// ResolveExecutableStrict returns the executable path resolved exclusively from
// /proc/<pid>/exe without falling back to PATH lookup via comm. It should be
// used for security-sensitive policy and taint-exemption checks where comm can
// be spoofed by the target process.
func ResolveExecutableStrict(pid uint32) string {
	return resolveExecutableStrict(pid, readExecutablePath)
}

func resolveExecutableStrict(pid uint32, readPath func(uint32) string) string {
	if readPath == nil {
		return ""
	}
	return strings.TrimSpace(readPath(pid))
}

// LookupCommPath resolves an executable path from PATH using the kernel comm name.
func LookupCommPath(comm string) string {
	return lookupCommPath(comm, exec.LookPath)
}

func lookupCommPath(comm string, lookPath func(string) (string, error)) string {
	comm = strings.TrimSpace(comm)
	if comm == "" || lookPath == nil {
		return ""
	}
	path, err := lookPath(comm)
	if err != nil {
		return ""
	}
	return path
}

func resolveExecutable(pid uint32, comm string, readPath func(uint32) string, lookPath func(string) (string, error)) string {
	if readPath != nil {
		if path := strings.TrimSpace(readPath(pid)); path != "" {
			return path
		}
	}

	return lookupCommPath(comm, lookPath)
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
