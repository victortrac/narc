package watchlist

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/bmatcuk/doublestar/v4"
	"golang.org/x/sys/unix"
)

// InodeEntry holds the resolved path and filesystem identity of a watched file.
type InodeEntry struct {
	Path  string
	Dev   uint32
	Inode uint64
}

type inodeEntryKey struct {
	dev   uint32
	inode uint64
}

// Manager resolves glob patterns into concrete inode entries.
type Manager struct {
	homeDir string // home directory for tilde expansion (may differ from os.UserHomeDir under sudo)
}

// NewManager creates a new Manager. homeDir is used for tilde expansion;
// pass the real user's home directory when running under sudo.
func NewManager(homeDir string) *Manager {
	return &Manager{homeDir: homeDir}
}

// ResolveGlobs expands the given glob patterns (with tilde expansion) and
// returns deduplicated InodeEntry values for each existing file found.
// Files that cannot be stat'd or do not exist are silently skipped.
func (m *Manager) ResolveGlobs(patterns []string) ([]InodeEntry, error) {
	seen := make(map[inodeEntryKey]struct{})
	var entries []InodeEntry

	for _, pattern := range patterns {
		pattern = m.expandTilde(pattern)

		var matches []string
		var err error
		if strings.Contains(pattern, "**") {
			// Use doublestar for recursive ** patterns
			matches, err = m.recursiveGlobMatches(pattern)
		} else {
			matches, err = filepath.Glob(pattern)
		}
		if err != nil {
			continue
		}

		for _, path := range matches {
			info, err := os.Stat(path)
			if err != nil {
				continue
			}
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok {
				continue
			}
			dev, err := kernelDevice(path)
			if err != nil {
				dev = uint32(stat.Dev)
			}

			key := inodeEntryKey{
				dev:   dev,
				inode: stat.Ino,
			}
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}

			entries = append(entries, InodeEntry{
				Path:  path,
				Dev:   dev,
				Inode: stat.Ino,
			})
		}
	}

	return entries, nil
}

func (m *Manager) recursiveGlobMatches(pattern string) ([]string, error) {
	matches, err := doublestar.FilepathGlob(pattern)
	if err != nil {
		return nil, err
	}
	if filepath.IsAbs(pattern) {
		return matches, nil
	}

	root := m.homeDir
	if root == "" {
		home, homeErr := os.UserHomeDir()
		if homeErr == nil && home != "" {
			root = home
		}
	}
	if root == "" {
		return matches, nil
	}

	rootedMatches, err := doublestar.FilepathGlob(filepath.Join(root, pattern))
	if err != nil {
		return nil, err
	}

	seen := make(map[string]struct{}, len(matches)+len(rootedMatches))
	combined := make([]string, 0, len(matches)+len(rootedMatches))
	for _, path := range matches {
		if _, ok := seen[path]; ok {
			continue
		}
		seen[path] = struct{}{}
		combined = append(combined, path)
	}
	for _, path := range rootedMatches {
		if _, ok := seen[path]; ok {
			continue
		}
		seen[path] = struct{}{}
		combined = append(combined, path)
	}
	return combined, nil
}

func kernelDevice(path string) (uint32, error) {
	resolvedPath, err := filepath.EvalSymlinks(path)
	if err == nil {
		path = resolvedPath
	}

	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return 0, fmt.Errorf("read mountinfo: %w", err)
	}

	return kernelDeviceFromMountInfo(path, string(data))
}

func kernelDeviceFromMountInfo(path, mountinfo string) (uint32, error) {
	cleanPath := filepath.Clean(path)
	bestLength := -1
	var bestDev uint32

	scanner := bufio.NewScanner(strings.NewReader(mountinfo))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 5 {
			continue
		}

		mountPoint := filepath.Clean(unescapeMountInfoPath(fields[4]))
		if !pathWithinMount(cleanPath, mountPoint) {
			continue
		}

		dev, err := mountDevice(fields[2])
		if err != nil {
			continue
		}

		if len(mountPoint) > bestLength {
			bestLength = len(mountPoint)
			bestDev = dev
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, fmt.Errorf("scan mountinfo: %w", err)
	}
	if bestLength == -1 {
		return 0, fmt.Errorf("no mountinfo entry for %s", cleanPath)
	}
	return bestDev, nil
}

func mountDevice(raw string) (uint32, error) {
	parts := strings.SplitN(raw, ":", 2)
	if len(parts) != 2 {
		return 0, fmt.Errorf("invalid mount device %q", raw)
	}

	major, err := strconv.ParseUint(parts[0], 10, 32)
	if err != nil {
		return 0, fmt.Errorf("parse mount major %q: %w", raw, err)
	}
	minor, err := strconv.ParseUint(parts[1], 10, 32)
	if err != nil {
		return 0, fmt.Errorf("parse mount minor %q: %w", raw, err)
	}

	return uint32(unix.Mkdev(uint32(major), uint32(minor))), nil
}

func pathWithinMount(path, mountPoint string) bool {
	if mountPoint == "/" {
		return strings.HasPrefix(path, "/")
	}
	return path == mountPoint || strings.HasPrefix(path, mountPoint+"/")
}

func unescapeMountInfoPath(value string) string {
	if !strings.Contains(value, "\\") {
		return value
	}

	var b strings.Builder
	b.Grow(len(value))
	for i := 0; i < len(value); i++ {
		if value[i] != '\\' || i+3 >= len(value) {
			b.WriteByte(value[i])
			continue
		}

		octal := value[i+1 : i+4]
		n, err := strconv.ParseUint(octal, 8, 8)
		if err != nil {
			b.WriteByte(value[i])
			continue
		}
		b.WriteByte(byte(n))
		i += 3
	}
	return b.String()
}

// expandTilde replaces a leading ~/ with the configured home directory.
func (m *Manager) expandTilde(path string) string {
	if !strings.HasPrefix(path, "~/") {
		return path
	}
	if m.homeDir != "" {
		return filepath.Join(m.homeDir, path[2:])
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}
	return filepath.Join(home, path[2:])
}
