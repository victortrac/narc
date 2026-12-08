package watchlist

import (
	"bufio"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/bmatcuk/doublestar/v4"
	"golang.org/x/sys/unix"
)

const (
	kernelMinorBits = 20
	kernelMinorMask = (1 << kernelMinorBits) - 1
	kernelMaxMajor  = (1 << (32 - kernelMinorBits)) - 1
)

// KernelDevFromStat converts a userspace stat(2) st_dev value into the
// Linux kernel's internal dev_t (i_sb->s_dev) encoding: (major << 20) | minor.
func KernelDevFromStat(statDev uint64) uint32 {
	major := unix.Major(statDev)
	minor := unix.Minor(statDev)
	return (major << kernelMinorBits) | (minor & kernelMinorMask)
}

type dirVisitKey struct {
	dev uint64
	ino uint64
}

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

type mountEntry struct {
	mountPoint          string
	mountPointWithSlash string
	dev                 uint32
}

// Manager resolves glob patterns into concrete inode entries.
type Manager struct {
	homeDir  string // home directory for tilde expansion (may differ from os.UserHomeDir under sudo)
	mu       sync.RWMutex
	skipDirs []string
}

// NewManager creates a new Manager. homeDir is used for tilde expansion;
// pass the real user's home directory when running under sudo.
func NewManager(homeDir string) *Manager {
	return &Manager{homeDir: homeDir}
}

// SetSkipDirs configures directory names or relative subpaths to prune during
// recursive ** walks unless explicitly targeted by a pattern's static prefix.
func (m *Manager) SetSkipDirs(dirs []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(dirs) == 0 {
		m.skipDirs = nil
		return
	}
	copied := make([]string, len(dirs))
	copy(copied, dirs)
	m.skipDirs = copied
}

func (m *Manager) getSkipDirs() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.skipDirs) == 0 {
		return nil
	}
	copied := make([]string, len(m.skipDirs))
	copy(copied, m.skipDirs)
	return copied
}

// SplitPatterns partitions file patterns into fast patterns (exact paths,
// single-star globs, and anchored directory ** globs) and broad background
// recursive patterns (where ** has a broad static prefix such as $HOME, /, or
// relative root).
func (m *Manager) SplitPatterns(patterns []string) (fast []string, background []string) {
	home := filepath.Clean(m.effectiveHomeDir())
	for _, p := range patterns {
		if !strings.Contains(p, "**") {
			fast = append(fast, p)
			continue
		}
		if strings.HasPrefix(p, "~/**") || strings.HasPrefix(p, "**") {
			background = append(background, p)
			continue
		}
		expanded := m.expandTilde(p)
		staticRoot := filepath.Clean(globStaticRoot(expanded))
		if staticRoot == "/" || staticRoot == "." || (home != "" && home != "." && staticRoot == home) {
			background = append(background, p)
			continue
		}
		fast = append(fast, p)
	}
	return fast, background
}

// ResolveSinglePath resolves a single concrete file path to its InodeEntry.
// Returns (entry, true) for existing regular files (following symlinks).
func (m *Manager) ResolveSinglePath(path string) (InodeEntry, bool) {
	mounts, mountErr := readMountInfo()
	return m.resolvePathWithMounts(path, mounts, mountErr)
}

// ResolvePaths resolves a batch of concrete file paths to deduplicated InodeEntry
// values while parsing /proc/self/mountinfo only once.
func (m *Manager) ResolvePaths(paths []string) []InodeEntry {
	if len(paths) == 0 {
		return nil
	}
	mounts, mountErr := readMountInfo()
	seen := make(map[inodeEntryKey]struct{}, len(paths))
	out := make([]InodeEntry, 0, len(paths))
	for _, path := range paths {
		entry, ok := m.resolvePathWithMounts(path, mounts, mountErr)
		if !ok {
			continue
		}
		key := inodeEntryKey{dev: entry.Dev, inode: entry.Inode}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, entry)
	}
	return out
}

func (m *Manager) resolvePathWithMounts(path string, mounts []mountEntry, mountErr error) (InodeEntry, bool) {
	expanded := m.expandTilde(path)
	info, err := os.Stat(expanded)
	if err != nil || !info.Mode().IsRegular() {
		return InodeEntry{}, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return InodeEntry{}, false
	}
	var dev uint32
	if mountErr == nil {
		if d, err := kernelDeviceFromMounts(expanded, mounts); err == nil {
			dev = d
		} else {
			dev = KernelDevFromStat(uint64(stat.Dev))
		}
	} else {
		dev = KernelDevFromStat(uint64(stat.Dev))
	}
	return InodeEntry{
		Path:  expanded,
		Dev:   dev,
		Inode: stat.Ino,
	}, true
}

// ResolveGlobs expands the given glob patterns (with tilde expansion) and
// returns deduplicated InodeEntry values for each existing file found.
// Files that cannot be stat'd or do not exist are silently skipped.
func (m *Manager) ResolveGlobs(patterns []string) ([]InodeEntry, error) {
	var entries []InodeEntry
	err := m.ResolveGlobsStream(context.Background(), patterns, 512, func(batch []InodeEntry) error {
		entries = append(entries, batch...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}

// ResolveGlobsStream expands the given glob patterns and delivers deduplicated
// InodeEntry batches to onBatch. /proc/self/mountinfo is parsed once per call,
// and recursive ** walks prune configured skip directories.
func (m *Manager) ResolveGlobsStream(ctx context.Context, patterns []string, batchSize int, onBatch func([]InodeEntry) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if batchSize <= 0 {
		batchSize = 256
	}

	skipDirs := m.getSkipDirs()
	mounts, mountErr := readMountInfo()
	seen := make(map[inodeEntryKey]struct{})
	var batch []InodeEntry

	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if onBatch != nil {
			if err := onBatch(batch); err != nil {
				return err
			}
		}
		batch = nil
		return nil
	}

	addCandidate := func(path string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			return nil
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil
		}

		var dev uint32
		if mountErr == nil {
			if d, err := kernelDeviceFromMounts(path, mounts); err == nil {
				dev = d
			} else {
				dev = KernelDevFromStat(uint64(stat.Dev))
			}
		} else {
			dev = KernelDevFromStat(uint64(stat.Dev))
		}

		key := inodeEntryKey{
			dev:   dev,
			inode: stat.Ino,
		}
		if _, exists := seen[key]; exists {
			return nil
		}
		seen[key] = struct{}{}

		batch = append(batch, InodeEntry{
			Path:  path,
			Dev:   dev,
			Inode: stat.Ino,
		})
		if len(batch) >= batchSize {
			return flush()
		}
		return nil
	}

	var recursiveGroupOrder []string
	recursiveGroups := make(map[string][]string)
	addRecursivePattern := func(pattern string) {
		cleanPattern := filepath.Clean(pattern)
		walkRoot := globStaticRoot(cleanPattern)
		if walkRoot == "" {
			walkRoot = "."
		}
		cleanWalkRoot := filepath.Clean(walkRoot)
		if _, exists := recursiveGroups[cleanWalkRoot]; !exists {
			recursiveGroupOrder = append(recursiveGroupOrder, cleanWalkRoot)
		}
		recursiveGroups[cleanWalkRoot] = append(recursiveGroups[cleanWalkRoot], filepath.ToSlash(cleanPattern))
	}

	for _, rawPattern := range patterns {
		if err := ctx.Err(); err != nil {
			return err
		}
		pattern := m.expandTilde(rawPattern)

		if strings.Contains(pattern, "**") {
			addRecursivePattern(pattern)
			if !filepath.IsAbs(pattern) {
				if root := m.effectiveHomeDir(); root != "" {
					addRecursivePattern(filepath.Join(root, pattern))
				}
			}
			continue
		}

		if !strings.ContainsAny(pattern, "*?[{") {
			if err := addCandidate(filepath.Clean(pattern)); err != nil {
				return err
			}
			continue
		}

		matches, err := doublestar.FilepathGlob(filepath.Clean(pattern))
		if err != nil {
			continue
		}
		for _, match := range matches {
			if err := addCandidate(match); err != nil {
				return err
			}
		}
	}

	for _, walkRoot := range recursiveGroupOrder {
		if err := m.walkRecursivePatterns(ctx, walkRoot, recursiveGroups[walkRoot], skipDirs, addCandidate); err != nil {
			return err
		}
	}

	return flush()
}

func (m *Manager) walkRecursivePatterns(ctx context.Context, cleanWalkRoot string, slashPatterns []string, skipDirs []string, onMatch func(string) error) error {
	rootInfo, err := os.Stat(cleanWalkRoot)
	if err != nil || !rootInfo.IsDir() {
		return nil
	}

	skipMatcher := m.compileSkipDirs(cleanWalkRoot, skipDirs)
	visited := make(map[dirVisitKey]struct{})

	var walkDir func(realDir, logicalDir string) error
	walkDir = func(realDir, logicalDir string) error {
		if err := ctx.Err(); err != nil {
			return err
		}

		info, err := os.Stat(realDir)
		if err != nil || !info.IsDir() {
			return nil
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			key := dirVisitKey{dev: uint64(stat.Dev), ino: stat.Ino}
			if _, seen := visited[key]; seen {
				return nil
			}
			visited[key] = struct{}{}
		}

		entries, err := os.ReadDir(realDir)
		if err != nil {
			return nil
		}

		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}

			name := entry.Name()
			childReal := filepath.Join(realDir, name)
			childLogical := filepath.Clean(filepath.Join(logicalDir, name))

			if entry.IsDir() {
				if skipMatcher.shouldSkip(filepath.ToSlash(childLogical), name) {
					continue
				}
				if err := walkDir(childReal, childLogical); err != nil {
					return err
				}
				continue
			}

			if entry.Type()&fs.ModeSymlink != 0 {
				targetInfo, statErr := os.Stat(childReal)
				if statErr != nil {
					continue
				}
				if targetInfo.IsDir() {
					if skipMatcher.shouldSkip(filepath.ToSlash(childLogical), name) {
						continue
					}
					if err := walkDir(childReal, childLogical); err != nil {
						return err
					}
					continue
				}
			}

			slashChild := filepath.ToSlash(childLogical)
			matchedAny := false
			for _, slashPattern := range slashPatterns {
				if matched, matchErr := doublestar.Match(slashPattern, slashChild); matchErr == nil && matched {
					matchedAny = true
					break
				}
			}
			if !matchedAny {
				continue
			}
			if err := onMatch(childLogical); err != nil {
				return err
			}
		}
		return nil
	}

	walkStart := cleanWalkRoot
	if linfo, err := os.Lstat(cleanWalkRoot); err == nil && linfo.Mode()&fs.ModeSymlink != 0 {
		if resolved, err := filepath.EvalSymlinks(cleanWalkRoot); err == nil {
			walkStart = filepath.Clean(resolved)
		}
	}

	return walkDir(walkStart, cleanWalkRoot)
}

func globStaticRoot(pattern string) string {
	slash := filepath.ToSlash(pattern)
	isAbs := strings.HasPrefix(slash, "/")
	parts := strings.Split(slash, "/")

	var static []string
	for _, part := range parts {
		if strings.ContainsAny(part, "*?[{") {
			break
		}
		static = append(static, part)
	}

	if isAbs {
		joined := strings.Join(static, "/")
		if joined == "" {
			return "/"
		}
		return filepath.FromSlash(joined)
	}
	if len(static) == 0 {
		return "."
	}
	return filepath.FromSlash(strings.Join(static, "/"))
}

type compiledSkipDirs struct {
	walkRootSlash string
	basenames     map[string]struct{}
	absSet        map[string]struct{}
	exactRel      []string
	suffixes      []string
}

func (m *Manager) compileSkipDirs(walkRoot string, skipDirs []string) compiledSkipDirs {
	cleanWalkRoot := filepath.ToSlash(filepath.Clean(walkRoot))
	c := compiledSkipDirs{
		walkRootSlash: cleanWalkRoot,
	}
	if len(skipDirs) == 0 {
		return c
	}
	for _, rawSkip := range skipDirs {
		s := strings.TrimSpace(rawSkip)
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, "~/") || strings.HasPrefix(s, "/") {
			expanded := filepath.ToSlash(filepath.Clean(m.expandTilde(s)))
			if cleanWalkRoot != expanded && !strings.HasPrefix(cleanWalkRoot, expanded+"/") {
				if c.absSet == nil {
					c.absSet = make(map[string]struct{})
				}
				c.absSet[expanded] = struct{}{}
			}
			continue
		}
		s = strings.Trim(filepath.ToSlash(s), "/")
		if s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			if c.basenames == nil {
				c.basenames = make(map[string]struct{})
			}
			c.basenames[s] = struct{}{}
			continue
		}
		c.exactRel = append(c.exactRel, s)
		c.suffixes = append(c.suffixes, "/"+s)
	}
	return c
}

func (c *compiledSkipDirs) shouldSkip(cleanDirSlash, base string) bool {
	if cleanDirSlash == c.walkRootSlash {
		return false
	}
	if len(c.basenames) > 0 {
		if _, ok := c.basenames[base]; ok {
			return true
		}
	}
	if len(c.absSet) > 0 {
		if _, ok := c.absSet[cleanDirSlash]; ok {
			return true
		}
	}
	for i, rel := range c.exactRel {
		if cleanDirSlash == rel || strings.HasSuffix(cleanDirSlash, c.suffixes[i]) {
			return true
		}
	}
	return false
}

func readMountInfo() ([]mountEntry, error) {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, fmt.Errorf("read mountinfo: %w", err)
	}
	return parseMountInfo(string(data))
}

func parseMountInfo(mountinfo string) ([]mountEntry, error) {
	var entries []mountEntry
	scanner := bufio.NewScanner(strings.NewReader(mountinfo))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 5 {
			continue
		}
		mountPoint := filepath.Clean(unescapeMountInfoPath(fields[4]))
		dev, err := mountDevice(fields[2])
		if err != nil {
			continue
		}
		mpWithSlash := mountPoint + "/"
		if mountPoint == "/" {
			mpWithSlash = "/"
		}
		entries = append(entries, mountEntry{
			mountPoint:          mountPoint,
			mountPointWithSlash: mpWithSlash,
			dev:                 dev,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan mountinfo: %w", err)
	}
	return entries, nil
}

func kernelDeviceFromMountInfo(path, mountinfo string) (uint32, error) {
	entries, err := parseMountInfo(mountinfo)
	if err != nil {
		return 0, err
	}
	return kernelDeviceFromMounts(path, entries)
}

func kernelDeviceFromMounts(path string, entries []mountEntry) (uint32, error) {
	if resolvedPath, err := filepath.EvalSymlinks(path); err == nil {
		path = resolvedPath
	}
	cleanPath := filepath.Clean(path)
	bestLength := -1
	var bestDev uint32

	for _, entry := range entries {
		if !pathWithinMount(cleanPath, entry) {
			continue
		}
		if len(entry.mountPoint) >= bestLength {
			bestLength = len(entry.mountPoint)
			bestDev = entry.dev
		}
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
	if major > kernelMaxMajor || minor > kernelMinorMask {
		return 0, fmt.Errorf("mount device %q out of kernel dev_t bounds", raw)
	}

	return (uint32(major) << kernelMinorBits) | (uint32(minor) & kernelMinorMask), nil
}

func pathWithinMount(path string, entry mountEntry) bool {
	if entry.mountPoint == "/" {
		return strings.HasPrefix(path, "/")
	}
	return path == entry.mountPoint || strings.HasPrefix(path, entry.mountPointWithSlash)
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

func (m *Manager) effectiveHomeDir() string {
	if m.homeDir != "" {
		return m.homeDir
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return home
}

// expandTilde replaces a leading ~ or ~/ with the configured home directory.
func (m *Manager) expandTilde(path string) string {
	if path == "~" {
		if home := m.effectiveHomeDir(); home != "" {
			return filepath.Clean(home)
		}
		return path
	}
	if !strings.HasPrefix(path, "~/") {
		return path
	}
	home := m.effectiveHomeDir()
	if home == "" {
		return path
	}
	return filepath.Join(home, path[2:])
}
