package taint

import (
	"fmt"
	"sync"
	"time"
)

// PathClassifier classifies sensitive file paths into taint tags.
type PathClassifier interface {
	Classify(path string) (Classification, bool)
}

// Graph owns the in-memory taint state and propagation rules.
type Graph struct {
	mu         sync.RWMutex
	state      State
	classifier PathClassifier
}

// NewGraph creates a taint graph with an empty state.
func NewGraph(classifier PathClassifier) *Graph {
	return &Graph{
		state:      zeroState(),
		classifier: classifier,
	}
}

// NewGraphWithState creates a taint graph with an existing state snapshot.
func NewGraphWithState(classifier PathClassifier, state State) *Graph {
	return &Graph{
		state:      normalizeState(state),
		classifier: classifier,
	}
}

// State returns a copy of the current taint state.
func (g *Graph) State() State {
	g.mu.RLock()
	defer g.mu.RUnlock()

	out := State{
		BootID:              g.state.BootID,
		LiveProcesses:       make(map[uint32]LiveProcess, len(g.state.LiveProcesses)),
		HistoricalProcesses: append([]HistoricalProcess(nil), g.state.HistoricalProcesses...),
		DerivedFiles:        make(map[string]DerivedFile, len(g.state.DerivedFiles)),
	}
	for pid, proc := range g.state.LiveProcesses {
		proc.ProviderTags = cloneStrings(proc.ProviderTags)
		out.LiveProcesses[pid] = proc
	}
	for path, file := range g.state.DerivedFiles {
		file.ProviderTags = cloneStrings(file.ProviderTags)
		out.DerivedFiles[path] = file
	}
	return out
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
		if proc.UID == 0 && existing.UID != 0 {
			proc.UID = existing.UID
		}
	}
	g.state.LiveProcesses[pid] = proc
	return proc, true
}

// RecordChildProcess propagates taint from parentPID to childPID.
func (g *Graph) RecordChildProcess(parentPID, childPID uint32, executable string, when time.Time) bool {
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
	}
	g.state.LiveProcesses[childPID] = child
	return true
}

// RecordCreatedFile tracks a file created by a tainted process.
func (g *Graph) RecordCreatedFile(pid uint32, path string, when time.Time) (DerivedFile, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()

	proc, ok := g.state.LiveProcesses[pid]
	if !ok {
		return DerivedFile{}, false
	}

	file := DerivedFile{
		Path:              path,
		ProviderTags:      cloneStrings(proc.ProviderTags),
		CreatedByPID:      pid,
		CreatedByUID:      proc.UID,
		CreatedByUsername: proc.Username,
		CreatedByUserKind: proc.UserKind,
		CreatedAt:         when,
		TaintReason:       fmt.Sprintf("created by tainted pid %d", pid),
	}
	g.state.DerivedFiles[path] = file
	return file, true
}

// RemoveProcess removes a live tainted process and preserves it as historical state.
func (g *Graph) RemoveProcess(pid uint32, when time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()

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
	return true
}

func (g *Graph) classificationForPath(path string) (Classification, bool) {
	if file, ok := g.state.DerivedFiles[path]; ok {
		return Classification{
			ProviderTags: cloneStrings(file.ProviderTags),
			Reason:       fmt.Sprintf("read derived file %s", path),
		}, true
	}
	if g.classifier == nil {
		return Classification{}, false
	}
	return g.classifier.Classify(path)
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
