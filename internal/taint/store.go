package taint

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"sync"

	"github.com/victortrac/narc/internal/userctx"
)

// Store is a JSON-backed taint state store.
type Store struct {
	mu   sync.Mutex
	path string
}

// NewStore returns a taint state store for path.
func NewStore(path string) (*Store, error) {
	return &Store{path: path}, nil
}

// Path returns the configured persistence path.
func (s *Store) Path() string {
	return s.path
}

// Load returns the saved taint state, or an empty initialized state if missing.
func (s *Store) Load() (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.loadLocked()
}

// Save writes state to disk atomically.
func (s *Store) Save(state State) error {
	data, err := json.MarshalIndent(normalizeState(state), "", "  ")
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	return s.writeBytesLocked(data)
}

// RestoreForBoot loads state and rewrites it for the supplied boot ID.
// Live process state is preserved only when the boot ID matches.
func (s *Store) RestoreForBoot(bootID string) (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	state, existed, err := s.loadLockedWithExists()
	if err != nil {
		return State{}, err
	}

	changed := !existed
	state = normalizeState(state)
	if len(state.LiveProcesses) > 0 && (state.BootID == "" || bootID == "" || state.BootID != bootID) {
		pids := make([]uint32, 0, len(state.LiveProcesses))
		for pid := range state.LiveProcesses {
			pids = append(pids, pid)
		}
		slices.Sort(pids)
		for _, pid := range pids {
			proc := state.LiveProcesses[pid]
			state.HistoricalProcesses = append(state.HistoricalProcesses, HistoricalProcess{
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
		}
		state.LiveProcesses = make(map[uint32]LiveProcess)
		changed = true
	}
	if state.BootID != bootID {
		state.BootID = bootID
		changed = true
	}

	if changed {
		if err := s.saveLocked(state); err != nil {
			return State{}, err
		}
	}
	return state, nil
}

func (s *Store) loadLocked() (State, error) {
	state, _, err := s.loadLockedWithExists()
	return state, err
}

func (s *Store) loadLockedWithExists() (State, bool, error) {
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return zeroState(), false, nil
	}
	if err != nil {
		return State{}, false, err
	}

	var state State
	if err := json.Unmarshal(data, &state); err != nil {
		return State{}, true, err
	}
	return normalizeState(state), true, nil
}

func (s *Store) saveLocked(state State) error {
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return s.writeBytesLocked(data)
}

func (s *Store) writeBytesLocked(data []byte) error {
	return userctx.WriteFileOwnedAtomic(s.path, data, 0600, ".taint-state-*.tmp")
}

func zeroState() State {
	return State{
		LiveProcesses: make(map[uint32]LiveProcess),
		DerivedFiles:  make(map[string]DerivedFile),
	}
}

func normalizeState(state State) State {
	if state.LiveProcesses == nil {
		state.LiveProcesses = make(map[uint32]LiveProcess)
	}
	if state.DerivedFiles == nil {
		state.DerivedFiles = make(map[string]DerivedFile)
	}
	return state
}

func cloneStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	cloned := make([]string, len(values))
	copy(cloned, values)
	return cloned
}
