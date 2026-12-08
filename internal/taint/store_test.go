package taint

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreSaveAndLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "taint-state.json")

	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}

	now := time.Unix(1710000000, 0).UTC()
	state := State{
		BootID: "boot-a",
		LiveProcesses: map[uint32]LiveProcess{
			1234: {
				PID:           1234,
				Executable:    "/usr/bin/aws",
				ProviderTags:  []string{"aws"},
				TaintReason:   "read ~/.aws/credentials",
				FirstSeenAt:   now,
				LastUpdatedAt: now,
			},
		},
		DerivedFiles: map[string]DerivedFile{
			"/tmp/export.txt": {
				Path:          "/tmp/export.txt",
				ProviderTags:  []string{"aws"},
				CreatedByPID:  1234,
				CreatedAt:     now,
				TaintReason:   "created by tainted pid 1234",
			},
		},
	}

	if err := store.Save(state); err != nil {
		t.Fatalf("Save() error: %v", err)
	}

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected taint-state file to exist: %v", err)
	}

	loaded, err := store.Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	if loaded.BootID != "boot-a" {
		t.Fatalf("loaded.BootID = %q, want %q", loaded.BootID, "boot-a")
	}
	if len(loaded.LiveProcesses) != 1 {
		t.Fatalf("expected 1 live process, got %d", len(loaded.LiveProcesses))
	}
	if len(loaded.DerivedFiles) != 1 {
		t.Fatalf("expected 1 derived file, got %d", len(loaded.DerivedFiles))
	}
}

func TestRestoreForBootMovesOldLiveProcessesToHistorical(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "taint-state.json")

	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}

	now := time.Unix(1710000000, 0).UTC()
	state := State{
		BootID: "boot-a",
		LiveProcesses: map[uint32]LiveProcess{
			2222: {
				PID:           2222,
				Executable:    "/usr/bin/curl",
				ProviderTags:  []string{"aws"},
				TaintReason:   "read ~/.aws/credentials",
				FirstSeenAt:   now,
				LastUpdatedAt: now,
			},
		},
	}
	if err := store.Save(state); err != nil {
		t.Fatalf("Save() error: %v", err)
	}

	restored, err := store.RestoreForBoot("boot-b")
	if err != nil {
		t.Fatalf("RestoreForBoot() error: %v", err)
	}

	if restored.BootID != "boot-b" {
		t.Fatalf("restored.BootID = %q, want %q", restored.BootID, "boot-b")
	}
	if len(restored.LiveProcesses) != 0 {
		t.Fatalf("expected live processes to be cleared across boot change, got %d", len(restored.LiveProcesses))
	}
	if len(restored.HistoricalProcesses) != 1 {
		t.Fatalf("expected 1 historical process, got %d", len(restored.HistoricalProcesses))
	}
	if restored.HistoricalProcesses[0].PID != 2222 {
		t.Fatalf("historical PID = %d, want %d", restored.HistoricalProcesses[0].PID, 2222)
	}
}

func TestRestoreForBootKeepsLiveProcessesOnSameBoot(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "taint-state.json")

	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}

	now := time.Unix(1710000000, 0).UTC()
	state := State{
		BootID: "boot-a",
		LiveProcesses: map[uint32]LiveProcess{
			3333: {
				PID:           3333,
				Executable:    "/usr/bin/python3",
				ProviderTags:  []string{"gcp"},
				TaintReason:   "read gcp service account",
				FirstSeenAt:   now,
				LastUpdatedAt: now,
			},
		},
	}
	if err := store.Save(state); err != nil {
		t.Fatalf("Save() error: %v", err)
	}

	restored, err := store.RestoreForBoot("boot-a")
	if err != nil {
		t.Fatalf("RestoreForBoot() error: %v", err)
	}

	if len(restored.LiveProcesses) != 1 {
		t.Fatalf("expected 1 live process, got %d", len(restored.LiveProcesses))
	}
	if len(restored.HistoricalProcesses) != 0 {
		t.Fatalf("expected 0 historical processes, got %d", len(restored.HistoricalProcesses))
	}
	if restored.LiveProcesses[3333].Executable != "/usr/bin/python3" {
		t.Fatalf("restored executable = %q, want %q", restored.LiveProcesses[3333].Executable, "/usr/bin/python3")
	}
}

func TestStorePermissionsAndEmptyBootIDHandling(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "taint-state.json")

	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}

	now := time.Unix(1710000000, 0).UTC()
	state := State{
		BootID: "",
		LiveProcesses: map[uint32]LiveProcess{
			300: {PID: 300, Executable: "/usr/bin/c", ProviderTags: []string{"aws"}, FirstSeenAt: now, LastUpdatedAt: now},
			100: {PID: 100, Executable: "/usr/bin/a", ProviderTags: []string{"ssh"}, FirstSeenAt: now, LastUpdatedAt: now},
			200: {PID: 200, Executable: "/usr/bin/b", ProviderTags: []string{"gcp"}, FirstSeenAt: now, LastUpdatedAt: now},
		},
	}
	if err := store.Save(state); err != nil {
		t.Fatalf("Save() error: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Fatalf("taint-state.json permissions = %04o, want 0600", perm)
	}

	restored, err := store.RestoreForBoot("boot-new")
	if err != nil {
		t.Fatalf("RestoreForBoot() error: %v", err)
	}
	if len(restored.LiveProcesses) != 0 {
		t.Fatalf("expected stale LiveProcesses with empty BootID to be cleared, got %d", len(restored.LiveProcesses))
	}
	if len(restored.HistoricalProcesses) != 3 {
		t.Fatalf("expected 3 historical processes, got %d", len(restored.HistoricalProcesses))
	}
	wantPIDs := []uint32{100, 200, 300}
	for i, want := range wantPIDs {
		if restored.HistoricalProcesses[i].PID != want {
			t.Fatalf("HistoricalProcesses[%d].PID = %d, want %d (sorted)", i, restored.HistoricalProcesses[i].PID, want)
		}
	}
}

func TestRestoreForBootSkipsDiskWriteWhenUnchanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "taint-state.json")

	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}

	now := time.Unix(1710000000, 0).UTC()
	if err := store.Save(State{
		BootID: "boot-same",
		LiveProcesses: map[uint32]LiveProcess{
			100: {PID: 100, Executable: "/usr/bin/a", ProviderTags: []string{"aws"}, FirstSeenAt: now, LastUpdatedAt: now},
		},
	}); err != nil {
		t.Fatalf("Save() error: %v", err)
	}

	past := time.Unix(1700000000, 0)
	if err := os.Chtimes(path, past, past); err != nil {
		t.Fatalf("Chtimes() error: %v", err)
	}

	restored, err := store.RestoreForBoot("boot-same")
	if err != nil {
		t.Fatalf("RestoreForBoot() error: %v", err)
	}
	if len(restored.LiveProcesses) != 1 {
		t.Fatalf("expected 1 live process, got %d", len(restored.LiveProcesses))
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error: %v", err)
	}
	if !info.ModTime().Equal(past) {
		t.Fatalf("expected unchanged RestoreForBoot to skip disk write, modtime changed from %v to %v", past, info.ModTime())
	}
}
