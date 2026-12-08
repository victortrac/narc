package taint

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGraphPropagatesTaintAcrossChildrenAndDerivedFiles(t *testing.T) {
	graph := NewGraph(DefaultClassifier{})
	now := time.Unix(1710000000, 0).UTC()

	if _, ok := graph.RecordFileRead(100, 1000, "victor", "login", "/usr/bin/aws", "/home/victor/.aws/credentials", now); !ok {
		t.Fatal("expected watched AWS credential read to taint pid 100")
	}
	if ok := graph.RecordChildProcess(100, 200, "/usr/bin/python3", now.Add(time.Second)); !ok {
		t.Fatal("expected child of tainted pid to inherit taint")
	}
	if _, ok := graph.RecordCreatedFile(200, "/tmp/export.txt", now.Add(2*time.Second)); !ok {
		t.Fatal("expected tainted child to create derived watched file")
	}
	if _, ok := graph.RecordFileRead(300, 1001, "other", "login", "/usr/bin/cat", "/tmp/export.txt", now.Add(3*time.Second)); !ok {
		t.Fatal("expected reading derived watched file to taint pid 300")
	}

	state := graph.State()
	if len(state.LiveProcesses) != 3 {
		t.Fatalf("expected 3 live tainted processes, got %d", len(state.LiveProcesses))
	}
	if !contains(state.LiveProcesses[100].ProviderTags, "aws") {
		t.Fatalf("expected pid 100 to include aws tags, got %v", state.LiveProcesses[100].ProviderTags)
	}
	if !contains(state.LiveProcesses[200].ProviderTags, "aws") {
		t.Fatalf("expected pid 200 to inherit aws tags, got %v", state.LiveProcesses[200].ProviderTags)
	}
	if !contains(state.LiveProcesses[300].ProviderTags, "aws") {
		t.Fatalf("expected pid 300 to inherit aws tags from derived file, got %v", state.LiveProcesses[300].ProviderTags)
	}
	if _, ok := state.DerivedFiles["/tmp/export.txt"]; !ok {
		t.Fatal("expected derived file to be tracked")
	}
}

func TestGraphRemoveProcessMovesLiveTaintToHistory(t *testing.T) {
	graph := NewGraph(DefaultClassifier{})
	now := time.Unix(1710000000, 0).UTC()

	if _, ok := graph.RecordFileRead(100, 1000, "victor", "login", "/usr/bin/aws", "/home/victor/.aws/credentials", now); !ok {
		t.Fatal("expected seed file read to taint pid 100")
	}
	if ok := graph.RemoveProcess(100, now.Add(time.Second)); !ok {
		t.Fatal("expected RemoveProcess to remove live taint")
	}

	state := graph.State()
	if len(state.LiveProcesses) != 0 {
		t.Fatalf("expected 0 live processes, got %d", len(state.LiveProcesses))
	}
	if len(state.HistoricalProcesses) != 1 {
		t.Fatalf("expected 1 historical process, got %d", len(state.HistoricalProcesses))
	}
	if state.HistoricalProcesses[0].PID != 100 {
		t.Fatalf("historical pid = %d, want 100", state.HistoricalProcesses[0].PID)
	}
}

func TestGraphPreservesActorIdentityAcrossTaintLifecycle(t *testing.T) {
	graph := NewGraph(DefaultClassifier{})
	now := time.Unix(1710000000, 0).UTC()

	if _, ok := graph.RecordFileRead(100, 0, "root", "root", "/usr/bin/aws", "/home/victor/.aws/credentials", now); !ok {
		t.Fatal("expected watched file read to taint pid 100")
	}
	if ok := graph.RecordChildProcess(100, 200, "/usr/bin/python3", now.Add(time.Second)); !ok {
		t.Fatal("expected child of tainted pid to inherit taint")
	}
	if _, ok := graph.RecordCreatedFile(200, "/tmp/export.txt", now.Add(2*time.Second)); !ok {
		t.Fatal("expected tainted child to create derived watched file")
	}
	if ok := graph.RemoveProcess(100, now.Add(3*time.Second)); !ok {
		t.Fatal("expected process removal to preserve historical taint")
	}

	state := graph.State()
	live := state.LiveProcesses[200]
	if live.UID != 0 || live.Username != "root" || live.UserKind != "root" {
		t.Fatalf("live process actor = (%d,%q,%q), want (0,%q,%q)", live.UID, live.Username, live.UserKind, "root", "root")
	}

	derived := state.DerivedFiles["/tmp/export.txt"]
	if derived.CreatedByUID != 0 || derived.CreatedByUsername != "root" || derived.CreatedByUserKind != "root" {
		t.Fatalf("derived file actor = (%d,%q,%q), want (0,%q,%q)", derived.CreatedByUID, derived.CreatedByUsername, derived.CreatedByUserKind, "root", "root")
	}

	historical := state.HistoricalProcesses[0]
	if historical.UID != 0 || historical.Username != "root" || historical.UserKind != "root" {
		t.Fatalf("historical actor = (%d,%q,%q), want (0,%q,%q)", historical.UID, historical.Username, historical.UserKind, "root", "root")
	}
}

func TestGraphCustomWatchedFileFallbackTaintsAsSecret(t *testing.T) {
	graph := NewGraph(DefaultClassifier{})
	now := time.Unix(1710000000, 0).UTC()

	proc, ok := graph.RecordFileRead(500, 1000, "victor", "login", "/usr/bin/cat", "/opt/company/custom-secret.txt", now)
	if !ok {
		t.Fatal("expected custom watched path to taint process")
	}
	if !contains(proc.ProviderTags, "secret") {
		t.Fatalf("expected fallback tag 'secret', got %v", proc.ProviderTags)
	}
	if proc.TaintReason != "read watched file /opt/company/custom-secret.txt" {
		t.Fatalf("unexpected TaintReason: %q", proc.TaintReason)
	}

	if _, ok := graph.RecordFileRead(501, 1000, "victor", "login", "/usr/bin/cat", "", now); ok {
		t.Fatal("expected empty path not to taint")
	}
}

func TestGraphUntaintAndClearAndPrune(t *testing.T) {
	dir := t.TempDir()
	existingFile := filepath.Join(dir, "exists.txt")
	missingFile := filepath.Join(dir, "missing.txt")
	if err := os.WriteFile(existingFile, []byte("x"), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	graph := NewGraph(DefaultClassifier{})
	now := time.Unix(1710000000, 0).UTC()

	graph.RecordFileRead(10, 1000, "victor", "login", "/usr/bin/cat", "/home/victor/.aws/credentials", now)
	graph.RecordFileRead(20, 1000, "victor", "login", "/usr/bin/cat", "/home/victor/.ssh/id_rsa", now)
	graph.RecordCreatedFile(10, existingFile, now)
	graph.RecordCreatedFile(20, missingFile, now)

	pruned := graph.PruneMissingDerivedFiles()
	if len(pruned) != 1 || pruned[0] != missingFile {
		t.Fatalf("PruneMissingDerivedFiles() = %v, want [%s]", pruned, missingFile)
	}

	if !graph.UntaintProcess(10, now.Add(time.Second)) {
		t.Fatal("expected UntaintProcess(10) to return true")
	}
	if graph.UntaintProcess(10, now.Add(2*time.Second)) {
		t.Fatal("expected second UntaintProcess(10) to return false")
	}

	if !graph.RemoveDerivedFile(existingFile) {
		t.Fatal("expected RemoveDerivedFile(existingFile) to return true")
	}
	if graph.RemoveDerivedFile(existingFile) {
		t.Fatal("expected second RemoveDerivedFile to return false")
	}

	// Re-add derived file and clear all live state.
	graph.RecordCreatedFile(20, existingFile, now.Add(3*time.Second))
	pids, files := graph.ClearAllLive(now.Add(4 * time.Second))
	if len(pids) != 1 || pids[0] != 20 {
		t.Fatalf("ClearAllLive pids = %v, want [20]", pids)
	}
	if len(files) != 1 || files[0] != existingFile {
		t.Fatalf("ClearAllLive files = %v, want [%s]", files, existingFile)
	}
	state := graph.State()
	if len(state.LiveProcesses) != 0 || len(state.DerivedFiles) != 0 {
		t.Fatalf("expected empty live processes and derived files, got %+v", state)
	}
	if len(state.HistoricalProcesses) != 2 {
		t.Fatalf("expected 2 historical processes, got %d", len(state.HistoricalProcesses))
	}
}

func TestGraphMaxHistoricalProcesses(t *testing.T) {
	now := time.Unix(1710000000, 0).UTC()
	initial := State{
		HistoricalProcesses: make([]HistoricalProcess, 1005),
	}
	for i := range initial.HistoricalProcesses {
		initial.HistoricalProcesses[i] = HistoricalProcess{PID: uint32(i + 1)}
	}
	graph := NewGraphWithState(DefaultClassifier{}, initial)
	if got := len(graph.State().HistoricalProcesses); got != 1000 {
		t.Fatalf("expected NewGraphWithState to cap historical processes at 1000, got %d", got)
	}

	graph.SetMaxHistoricalProcesses(3)
	state := graph.State()
	if len(state.HistoricalProcesses) != 3 {
		t.Fatalf("expected 3 historical processes after cap, got %d", len(state.HistoricalProcesses))
	}
	if state.HistoricalProcesses[0].PID != 1003 || state.HistoricalProcesses[2].PID != 1005 {
		t.Fatalf("expected newest 3 historical processes [1003..1005], got %+v", state.HistoricalProcesses)
	}

	graph.RecordFileRead(2000, 1000, "victor", "login", "/usr/bin/cat", "/home/victor/.aws/credentials", now)
	graph.RemoveProcess(2000, now.Add(time.Second))
	state = graph.State()
	if len(state.HistoricalProcesses) != 3 || state.HistoricalProcesses[2].PID != 2000 {
		t.Fatalf("expected cap to stay at 3 with newest pid 2000, got %+v", state.HistoricalProcesses)
	}
}

func TestGraphDerivedFileMergesTagsAndDoesNotShadowClassifier(t *testing.T) {
	graph := NewGraph(DefaultClassifier{})
	now := time.Unix(1710000000, 0).UTC()

	graph.RecordFileRead(10, 1000, "victor", "login", "/usr/bin/ssh", "/home/victor/.ssh/id_ed25519", now)
	graph.RecordFileRead(20, 1000, "victor", "login", "/usr/bin/gcloud", "/home/victor/.config/gcloud/credentials.db", now)

	// Uncleaned paths should canonicalize and merge tags instead of overwriting.
	if _, ok := graph.RecordCreatedFile(10, "/home/victor/.aws//credentials", now); !ok {
		t.Fatal("expected RecordCreatedFile(10) to succeed")
	}
	derived, ok := graph.RecordCreatedFile(20, "/home/victor/.aws/./credentials", now.Add(time.Second))
	if !ok {
		t.Fatal("expected RecordCreatedFile(20) to succeed")
	}
	if derived.Path != "/home/victor/.aws/credentials" {
		t.Fatalf("derived path = %q, want cleaned path", derived.Path)
	}
	if !contains(derived.ProviderTags, "ssh") || !contains(derived.ProviderTags, "gcp") {
		t.Fatalf("expected merged derived tags [ssh gcp], got %v", derived.ProviderTags)
	}

	// Reading the file must merge DefaultClassifier ("aws") with DerivedFiles ("ssh", "gcp").
	proc, ok := graph.RecordFileRead(30, 1000, "victor", "login", "/usr/bin/cat", "/home/victor/.aws/credentials", now.Add(2*time.Second))
	if !ok {
		t.Fatal("expected RecordFileRead(30) to succeed")
	}
	for _, want := range []string{"aws", "ssh", "gcp"} {
		if !contains(proc.ProviderTags, want) {
			t.Fatalf("expected reader tags %v to contain %q", proc.ProviderTags, want)
		}
	}
}

func TestGraphRecordChildProcessGuardsAndPreservesMetadata(t *testing.T) {
	graph := NewGraph(DefaultClassifier{})
	now := time.Unix(1710000000, 0).UTC()

	graph.RecordFileRead(100, 1000, "victor", "login", "/usr/bin/aws", "/home/victor/.aws/credentials", now)

	if graph.RecordChildProcess(0, 200, "/bin/sh", now) {
		t.Fatal("expected parentPID=0 to be rejected")
	}
	if graph.RecordChildProcess(100, 0, "/bin/sh", now) {
		t.Fatal("expected childPID=0 to be rejected")
	}
	if graph.RecordChildProcess(100, 100, "/bin/sh", now) {
		t.Fatal("expected parentPID==childPID to be rejected")
	}

	// Child already tainted with concrete metadata should not be clobbered by empty executable.
	graph.RecordFileRead(200, 1001, "alice", "login", "/usr/bin/python3", "/home/alice/.ssh/id_rsa", now)
	if !graph.RecordChildProcess(100, 200, "", now.Add(time.Second)) {
		t.Fatal("expected RecordChildProcess(100, 200) to succeed")
	}
	child := graph.State().LiveProcesses[200]
	if child.Executable != "/usr/bin/python3" {
		t.Fatalf("expected existing executable preserved, got %q", child.Executable)
	}
	if child.Username != "alice" || child.UID != 1001 {
		t.Fatalf("expected existing child actor preserved, got (%d, %q)", child.UID, child.Username)
	}
	if !contains(child.ProviderTags, "aws") || !contains(child.ProviderTags, "ssh") {
		t.Fatalf("expected merged child tags, got %v", child.ProviderTags)
	}
}

func TestGraphRecordFileReadPreservesRootUIDTransition(t *testing.T) {
	graph := NewGraph(DefaultClassifier{})
	now := time.Unix(1710000000, 0).UTC()

	graph.RecordFileRead(100, 1000, "victor", "login", "/usr/bin/sudo", "/home/victor/.aws/credentials", now)
	proc, ok := graph.RecordFileRead(100, 0, "root", "root", "/usr/bin/sudo", "/etc/shadow", now.Add(time.Second))
	if !ok {
		t.Fatal("expected root file read to succeed")
	}
	if proc.UID != 0 || proc.Username != "root" || proc.UserKind != "root" {
		t.Fatalf("expected UID=0 transition preserved, got (%d, %q, %q)", proc.UID, proc.Username, proc.UserKind)
	}
}

func TestGraphDeepCopiesInputAndHistoricalTags(t *testing.T) {
	inTags := []string{"aws"}
	histTags := []string{"ssh"}
	initial := State{
		LiveProcesses: map[uint32]LiveProcess{
			10: {PID: 10, ProviderTags: inTags},
		},
		HistoricalProcesses: []HistoricalProcess{
			{PID: 5, ProviderTags: histTags},
		},
	}
	graph := NewGraphWithState(DefaultClassifier{}, initial)

	// Mutate caller slices after constructing graph.
	inTags[0] = "mutated"
	histTags[0] = "mutated"

	s1 := graph.State()
	if s1.LiveProcesses[10].ProviderTags[0] != "aws" {
		t.Fatalf("NewGraphWithState did not deep-copy LiveProcesses tags: %v", s1.LiveProcesses[10].ProviderTags)
	}
	if s1.HistoricalProcesses[0].ProviderTags[0] != "ssh" {
		t.Fatalf("NewGraphWithState did not deep-copy HistoricalProcesses tags: %v", s1.HistoricalProcesses[0].ProviderTags)
	}

	// Mutate snapshot returned by State().
	s1.HistoricalProcesses[0].ProviderTags[0] = "corrupted"
	s2 := graph.State()
	if s2.HistoricalProcesses[0].ProviderTags[0] != "ssh" {
		t.Fatalf("State() did not deep-copy HistoricalProcesses tags: %v", s2.HistoricalProcesses[0].ProviderTags)
	}
}

func TestGraphPointQueriesAndDerivedFilesCap(t *testing.T) {
	graph := NewGraph(DefaultClassifier{})
	graph.SetMaxDerivedFiles(2)

	t0 := time.Unix(1710000000, 0).UTC()
	if graph.IsLiveTainted(42) {
		t.Fatal("expected pid 42 untainted initially")
	}
	if _, ok := graph.LiveProcess(42); ok {
		t.Fatal("expected LiveProcess(42) = false initially")
	}

	graph.RecordFileRead(42, 1000, "victor", "login", "/usr/bin/python3", "/home/victor/.aws/credentials", t0)
	if !graph.IsLiveTainted(42) {
		t.Fatal("expected pid 42 live-tainted")
	}
	proc, ok := graph.LiveProcess(42)
	if !ok || proc.Executable != "/usr/bin/python3" {
		t.Fatalf("LiveProcess(42) = (%+v, %v), want python3", proc, ok)
	}
	proc.ProviderTags[0] = "mutated"
	proc2, _ := graph.LiveProcess(42)
	if proc2.ProviderTags[0] != "aws" {
		t.Fatalf("LiveProcess did not clone ProviderTags: %v", proc2.ProviderTags)
	}

	pids := graph.LivePIDs()
	if len(pids) != 1 || pids[0] != 42 {
		t.Fatalf("LivePIDs() = %v, want [42]", pids)
	}

	// Create 3 derived files with cap=2 -> oldest (/tmp/a) must be evicted.
	graph.RecordCreatedFile(42, "/tmp/a", t0.Add(1*time.Second))
	graph.RecordCreatedFile(42, "/tmp/b", t0.Add(2*time.Second))
	graph.RecordCreatedFile(42, "/tmp/c", t0.Add(3*time.Second))

	paths := graph.DerivedPaths()
	if len(paths) != 2 {
		t.Fatalf("DerivedPaths() len = %d, want 2: %v", len(paths), paths)
	}
	state := graph.State()
	if _, exists := state.DerivedFiles["/tmp/a"]; exists {
		t.Fatalf("expected oldest derived file /tmp/a to be evicted, got %+v", state.DerivedFiles)
	}
	if _, exists := state.DerivedFiles["/tmp/b"]; !exists {
		t.Fatal("expected /tmp/b retained")
	}
	if _, exists := state.DerivedFiles["/tmp/c"]; !exists {
		t.Fatal("expected /tmp/c retained")
	}
}
