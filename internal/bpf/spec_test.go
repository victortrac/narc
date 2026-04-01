package bpf

import (
	"testing"

	"github.com/cilium/ebpf"
)

func TestFilePolicyMapSupportsPrepopulationScale(t *testing.T) {
	spec, err := loadAudit()
	if err != nil {
		t.Fatalf("loadAudit: %v", err)
	}

	filePolicy, ok := spec.Maps["file_policy"]
	if !ok {
		t.Fatal("file_policy map spec not found")
	}

	if filePolicy.Type != ebpf.LRUHash {
		t.Fatalf("file_policy map type = %v, want %v", filePolicy.Type, ebpf.LRUHash)
	}

	if filePolicy.MaxEntries < 65536 {
		t.Fatalf("file_policy max_entries = %d, want at least 65536", filePolicy.MaxEntries)
	}
}

func TestEventsMapPresent(t *testing.T) {
	spec, err := loadAudit()
	if err != nil {
		t.Fatalf("loadAudit: %v", err)
	}

	eventsMap, ok := spec.Maps["events"]
	if !ok {
		t.Fatal("events map spec not found")
	}

	if eventsMap.Type != ebpf.RingBuf {
		t.Fatalf("events map type = %v, want %v", eventsMap.Type, ebpf.RingBuf)
	}
}

func TestNetworkEventsMapPresent(t *testing.T) {
	spec, err := loadAudit()
	if err != nil {
		t.Fatalf("loadAudit: %v", err)
	}

	eventsMap, ok := spec.Maps["network_events"]
	if !ok {
		t.Fatal("network_events map spec not found")
	}

	if eventsMap.Type != ebpf.RingBuf {
		t.Fatalf("network_events map type = %v, want %v", eventsMap.Type, ebpf.RingBuf)
	}
}

func TestSocketConnectProgramPresent(t *testing.T) {
	spec, err := loadAudit()
	if err != nil {
		t.Fatalf("loadAudit: %v", err)
	}

	prog, ok := spec.Programs["audit_socket_connect"]
	if !ok {
		t.Fatal("audit_socket_connect program spec not found")
	}
	if prog.Type != ebpf.LSM {
		t.Fatalf("audit_socket_connect program type = %v, want %v", prog.Type, ebpf.LSM)
	}
}

func TestNetworkPolicyMapsPresent(t *testing.T) {
	spec, err := loadAudit()
	if err != nil {
		t.Fatalf("loadAudit: %v", err)
	}

	networkPolicy, ok := spec.Maps["network_policy"]
	if !ok {
		t.Fatal("network_policy map spec not found")
	}
	if networkPolicy.Type != ebpf.LRUHash {
		t.Fatalf("network_policy map type = %v, want %v", networkPolicy.Type, ebpf.LRUHash)
	}

	executableNetworkPolicy, ok := spec.Maps["executable_network_policy"]
	if !ok {
		t.Fatal("executable_network_policy map spec not found")
	}
	if executableNetworkPolicy.Type != ebpf.LRUHash {
		t.Fatalf("executable_network_policy map type = %v, want %v", executableNetworkPolicy.Type, ebpf.LRUHash)
	}

	taintedPIDs, ok := spec.Maps["tainted_pids"]
	if !ok {
		t.Fatal("tainted_pids map spec not found")
	}
	if taintedPIDs.Type != ebpf.Hash {
		t.Fatalf("tainted_pids map type = %v, want %v", taintedPIDs.Type, ebpf.Hash)
	}
}

func TestNetworkWatchlistMapPresent(t *testing.T) {
	spec, err := loadAudit()
	if err != nil {
		t.Fatalf("loadAudit: %v", err)
	}

	watchlistMap, ok := spec.Maps["network_watchlist"]
	if !ok {
		t.Fatal("network_watchlist map spec not found")
	}
	if watchlistMap.Type != ebpf.LRUHash {
		t.Fatalf("network_watchlist map type = %v, want %v", watchlistMap.Type, ebpf.LRUHash)
	}
}

func TestHostnameTemplateMapsPresent(t *testing.T) {
	spec, err := loadAudit()
	if err != nil {
		t.Fatalf("loadAudit: %v", err)
	}

	watchlistMap, ok := spec.Maps["hostname_watchlist"]
	if !ok {
		t.Fatal("hostname_watchlist map spec not found")
	}
	if watchlistMap.Type != ebpf.LRUHash {
		t.Fatalf("hostname_watchlist map type = %v, want %v", watchlistMap.Type, ebpf.LRUHash)
	}

	policyMap, ok := spec.Maps["executable_hostname_policy"]
	if !ok {
		t.Fatal("executable_hostname_policy map spec not found")
	}
	if policyMap.Type != ebpf.LRUHash {
		t.Fatalf("executable_hostname_policy map type = %v, want %v", policyMap.Type, ebpf.LRUHash)
	}
}

func TestCreateEventMapsAndProgramsPresent(t *testing.T) {
	spec, err := loadAudit()
	if err != nil {
		t.Fatalf("loadAudit: %v", err)
	}

	createEvents, ok := spec.Maps["create_events"]
	if !ok {
		t.Fatal("create_events map spec not found")
	}
	if createEvents.Type != ebpf.RingBuf {
		t.Fatalf("create_events map type = %v, want %v", createEvents.Type, ebpf.RingBuf)
	}

	pendingCreates, ok := spec.Maps["pending_creates"]
	if !ok {
		t.Fatal("pending_creates map spec not found")
	}
	if pendingCreates.Type != ebpf.Hash {
		t.Fatalf("pending_creates map type = %v, want %v", pendingCreates.Type, ebpf.Hash)
	}

	if _, ok := spec.Programs["audit_enter_openat"]; !ok {
		t.Fatal("audit_enter_openat program spec not found")
	}
	if _, ok := spec.Programs["audit_exit_openat"]; !ok {
		t.Fatal("audit_exit_openat program spec not found")
	}
}
