package taint

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"
)

const defaultMaxHistoricalProcesses = 1000

// PathClassifier classifies sensitive file paths into taint tags.
type PathClassifier interface {
	Classify(path string) (Classification, bool)
}

// Graph owns the in-memory taint state and propagation rules.
type Graph struct {
	mu            sync.RWMutex
	state         State
	classifier    PathClassifier
	maxHistorical int
}

// NewGraph creates a taint graph with an empty state.
func NewGraph(classifier PathClassifier) *Graph {
	return &Graph{
		state:         zeroState(),
		classifier:    classifier,
		maxHistorical: defaultMaxHistoricalProcesses,
	}
}

// NewGraphWithState creates a taint graph with a deep copy of an existing state snapshot.
func NewGraphWithState(classifier PathClassifier, state State) *Graph {
	g := &Graph{
		state:         cloneState(normalizeState(state)),
		classifier:    classifier,
		maxHistorical: defaultMaxHistoricalProcesses,
	}
	g.trimHistoricalLocked()
	return g
}

// SetMaxHistoricalProcesses configures the maximum number of historical
// process records retained by the graph (defaults to 1000 when max <= 0).
func (g *Graph) SetMaxHistoricalProcesses(max int) {
	if max <= 0 {
		max = defaultMaxHistoricalProcesses
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.maxHistorical = max
	g.trimHistoricalLocked()
}

// State returns a deep copy of the current taint state.
func (g *Graph) State() State {
	g.mu.RLock()
	defer g.mu.RUnlock()

	return cloneState(g.state)
}

func cloneState(state State) State {
	out := State{
		BootID:        state.BootID,
		LiveProcesses: make(map[uint32]LiveProcess, len(state.LiveProcesses)),
		DerivedFiles:  make(map[string]DerivedFile, len(state.DerivedFiles)),
	}
	if len(state.HistoricalProcesses) > 0 {
		out.HistoricalProcesses = make([]HistoricalProcess, len(state.HistoricalProcesses))
		for i, proc := range state.HistoricalProcesses {
			proc.ProviderTags = cloneStrings(proc.ProviderTags)
			out.HistoricalProcesses[i] = proc
		}
	}
	for pid, proc := range state.LiveProcesses {
		proc.ProviderTags = cloneStrings(proc.ProviderTags)
		out.LiveProcesses[pid] = proc
	}
	for path, file := range state.DerivedFiles {
		clean := cleanDerivedPath(path)
		if clean == "" {
			clean = cleanDerivedPath(file.Path)
		}
		if clean == "" {
			continue
		}
		file.Path = clean
		file.ProviderTags = cloneStrings(file.ProviderTags)
		out.DerivedFiles[clean] = file
	}
	return out
}

func cleanDerivedPath(path string) string {
	if path == "" {
		return ""
	}
	return filepath.Clean(path)
}

// RecordFileRead taints pid when path is watched or derived.
func (g *Graph) RecordFileRead(pid, uid uint32, username, userKind, executable, path string, when time.Time) (LiveProcess, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()

	classification, ok := g.classificationForPath(path)
	if !ok {
		return LiveProcess{}, false
	}

	proc := LiveProcess{
		PID:           pid,
		UID:           uid,
		Username:      username,
		UserKind:      userKind,
		Executable:    executable,
		ProviderTags:  cloneStrings(classification.ProviderTags),
		TaintReason:   classification.Reason,
		FirstSeenAt:   when,
		LastUpdatedAt: when,
	}

	if existing, exists := g.state.LiveProcesses[pid]; exists {
		proc.FirstSeenAt = existing.FirstSeenAt
		proc.ProviderTags = mergeTags(existing.ProviderTags, classification.ProviderTags)
		if proc.Executable == "" {
			proc.Executable = existing.Executable
		}
		if proc.Username == "" {
			proc.Username = existing.Username
		}
		if proc.UserKind == "" {
			proc.UserKind = existing.UserKind
		}
	}
	g.state.LiveProcesses[pid] = proc
	proc.ProviderTags = cloneStrings(proc.ProviderTags)
	return proc, true
}

// RecordChildProcess propagates taint from parentPID to childPID.
func (g *Graph) RecordChildProcess(parentPID, childPID uint32, executable string, when time.Time) bool {
	if parentPID == 0 || childPID == 0 || parentPID == childPID {
		return false
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	parent, ok := g.state.LiveProcesses[parentPID]
	if !ok {
		return false
	}

	child := LiveProcess{
		PID:           childPID,
		UID:           parent.UID,
		Username:      parent.Username,
		UserKind:      parent.UserKind,
		Executable:    executable,
		ProviderTags:  cloneStrings(parent.ProviderTags),
		TaintReason:   fmt.Sprintf("child of tainted pid %d", parentPID),
		FirstSeenAt:   when,
		LastUpdatedAt: when,
	}
	if existing, exists := g.state.LiveProcesses[childPID]; exists {
		child.FirstSeenAt = existing.FirstSeenAt
		child.ProviderTags = mergeTags(existing.ProviderTags, child.ProviderTags)
		if child.Executable == "" {
			child.Executable = existing.Executable
		}
		if existing.Username != "" {
			child.UID = existing.UID
			child.Username = existing.Username
		}
		if existing.UserKind != "" {
			child.UserKind = existing.UserKind
		}
		if existing.TaintReason != "" {
			child.TaintReason = existing.TaintReason
		}
	}
	g.state.LiveProcesses[childPID] = child
	return true
}

// RecordCreatedFile tracks a file created by a tainted process.
func (g *Graph) RecordCreatedFile(pid uint32, path string, when time.Time) (DerivedFile, bool) {
	cleanPath := cleanDerivedPath(path)
	if cleanPath == "" {
		return DerivedFile{}, false
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	proc, ok := g.state.LiveProcesses[pid]
	if !ok {
		return DerivedFile{}, false
	}

	tags := cloneStrings(proc.ProviderTags)
	if existing, exists := g.state.DerivedFiles[cleanPath]; exists {
		tags = mergeTags(existing.ProviderTags, tags)
	}

	file := DerivedFile{
		Path:              cleanPath,
		ProviderTags:      tags,
		CreatedByPID:      pid,
		CreatedByUID:      proc.UID,
		CreatedByUsername: proc.Username,
		CreatedByUserKind: proc.UserKind,
		CreatedAt:         when,
		TaintReason:       fmt.Sprintf("created by tainted pid %d", pid),
	}
	g.state.DerivedFiles[cleanPath] = file
	file.ProviderTags = cloneStrings(file.ProviderTags)
	return file, true
}

// RemoveProcess removes a live tainted process and preserves it as historical state.
func (g *Graph) RemoveProcess(pid uint32, when time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.removeLiveProcessLocked(pid, when)
}

// UntaintProcess clears live taint for pid and moves it to historical state.
// Returns true if pid was currently live-tainted.
func (g *Graph) UntaintProcess(pid uint32, when time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.removeLiveProcessLocked(pid, when)
}

// RemoveDerivedFile removes a derived file entry by path.
func (g *Graph) RemoveDerivedFile(path string) bool {
	cleanPath := cleanDerivedPath(path)
	if cleanPath == "" {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.state.DerivedFiles[cleanPath]; !ok {
		return false
	}
	delete(g.state.DerivedFiles, cleanPath)
	return true
}

// ClearAllLive moves all live tainted processes to historical state and clears
// all derived watched files, returning the cleared PIDs and file paths.
func (g *Graph) ClearAllLive(when time.Time) (pids []uint32, files []string) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if len(g.state.LiveProcesses) > 0 {
		pids = make([]uint32, 0, len(g.state.LiveProcesses))
		for pid := range g.state.LiveProcesses {
			pids = append(pids, pid)
		}
		slices.Sort(pids)
		for _, pid := range pids {
			g.removeLiveProcessLocked(pid, when)
		}
	}

	if len(g.state.DerivedFiles) > 0 {
		files = make([]string, 0, len(g.state.DerivedFiles))
		for path := range g.state.DerivedFiles {
			files = append(files, path)
		}
		slices.Sort(files)
		g.state.DerivedFiles = make(map[string]DerivedFile)
	}

	return pids, files
}

// PruneMissingDerivedFiles removes DerivedFiles entries whose paths no longer
// exist on disk and returns the removed paths.
func (g *Graph) PruneMissingDerivedFiles() []string {
	type derivedSnapshot struct {
		path      string
		createdAt time.Time
	}

	g.mu.RLock()
	snapshots := make([]derivedSnapshot, 0, len(g.state.DerivedFiles))
	for path, file := range g.state.DerivedFiles {
		snapshots = append(snapshots, derivedSnapshot{path: path, createdAt: file.CreatedAt})
	}
	g.mu.RUnlock()

	var missing []derivedSnapshot
	for _, snap := range snapshots {
		if _, err := os.Stat(snap.path); errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			missing = append(missing, snap)
		}
	}
	if len(missing) == 0 {
		return nil
	}

	g.mu.Lock()
	var removed []string
	for _, snap := range missing {
		cur, ok := g.state.DerivedFiles[snap.path]
		if !ok || !cur.CreatedAt.Equal(snap.createdAt) {
			continue
		}
		delete(g.state.DerivedFiles, snap.path)
		removed = append(removed, snap.path)
	}
	g.mu.Unlock()

	slices.Sort(removed)
	return removed
}

func (g *Graph) removeLiveProcessLocked(pid uint32, when time.Time) bool {
	proc, ok := g.state.LiveProcesses[pid]
	if !ok {
		return false
	}
	if !when.IsZero() {
		proc.LastUpdatedAt = when
	}
	g.state.HistoricalProcesses = append(g.state.HistoricalProcesses, HistoricalProcess{
		PID:           proc.PID,
		UID:           proc.UID,
		Username:      proc.Username,
		UserKind:      proc.UserKind,
		Executable:    proc.Executable,
		ProviderTags:  cloneStrings(proc.ProviderTags),
		TaintReason:   proc.TaintReason,
		FirstSeenAt:   proc.FirstSeenAt,
		LastUpdatedAt: proc.LastUpdatedAt,
	})
	delete(g.state.LiveProcesses, pid)
	g.trimHistoricalLocked()
	return true
}

func (g *Graph) trimHistoricalLocked() {
	max := g.maxHistorical
	if max <= 0 {
		max = defaultMaxHistoricalProcesses
	}
	if len(g.state.HistoricalProcesses) <= max {
		return
	}
	excess := len(g.state.HistoricalProcesses) - max
	trimmed := make([]HistoricalProcess, max)
	copy(trimmed, g.state.HistoricalProcesses[excess:])
	g.state.HistoricalProcesses = trimmed
}

func (g *Graph) classificationForPath(path string) (Classification, bool) {
	if path == "" {
		return Classification{}, false
	}
	cleanPath := cleanDerivedPath(path)

	derived, hasDerived := g.state.DerivedFiles[cleanPath]
	var classified Classification
	var hasClassified bool
	if g.classifier != nil {
		classified, hasClassified = g.classifier.Classify(cleanPath)
	}

	if hasDerived && hasClassified {
		return Classification{
			ProviderTags: mergeTags(classified.ProviderTags, derived.ProviderTags),
			Reason:       fmt.Sprintf("%s; read derived file %s", classified.Reason, cleanPath),
		}, true
	}
	if hasDerived {
		return Classification{
			ProviderTags: cloneStrings(derived.ProviderTags),
			Reason:       fmt.Sprintf("read derived file %s", cleanPath),
		}, true
	}
	if hasClassified {
		return classified, true
	}
	return Classification{
		ProviderTags: []string{"secret"},
		Reason:       fmt.Sprintf("read watched file %s", cleanPath),
	}, true
}

func mergeTags(left, right []string) []string {
	seen := make(map[string]struct{}, len(left)+len(right))
	var merged []string
	for _, tag := range left {
		if _, ok := seen[tag]; ok {
			continue
		}
		seen[tag] = struct{}{}
		merged = append(merged, tag)
	}
	for _, tag := range right {
		if _, ok := seen[tag]; ok {
			continue
		}
		seen[tag] = struct{}{}
		merged = append(merged, tag)
	}
	return merged
}
