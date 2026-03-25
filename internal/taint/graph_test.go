package taint

import (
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
