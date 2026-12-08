package bpf

import (
	"bytes"
	"debug/elf"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

func TestFilePolicyMapSupportsPrepopulationScale(t *testing.T) {
	spec, err := loadAudit()
	if err != nil {
		t.Fatalf("loadAudit: %v", err)
	}

	sensitiveInodes, ok := spec.Maps["sensitive_inodes"]
	if !ok {
		t.Fatal("sensitive_inodes map spec not found")
	}
	if sensitiveInodes.Type != ebpf.Hash {
		t.Fatalf("sensitive_inodes map type = %v, want %v", sensitiveInodes.Type, ebpf.Hash)
	}
	if sensitiveInodes.MaxEntries < 65536 {
		t.Fatalf("sensitive_inodes max_entries = %d, want at least 65536", sensitiveInodes.MaxEntries)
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
	if filePolicy.KeySize != 16 {
		t.Fatalf("file_policy key_size = %d, want 16", filePolicy.KeySize)
	}

	exeFilePolicy, ok := spec.Maps["executable_file_policy"]
	if !ok {
		t.Fatal("executable_file_policy map spec not found")
	}
	if exeFilePolicy.Type != ebpf.Hash {
		t.Fatalf("executable_file_policy map type = %v, want %v", exeFilePolicy.Type, ebpf.Hash)
	}
	if exeFilePolicy.MaxEntries < 131072 {
		t.Fatalf("executable_file_policy max_entries = %d, want at least 131072", exeFilePolicy.MaxEntries)
	}
	if exeFilePolicy.KeySize != 24 {
		t.Fatalf("executable_file_policy key_size = %d, want 24", exeFilePolicy.KeySize)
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
	if prog.AttachTo != "socket_connect" {
		t.Fatalf("audit_socket_connect attach_to = %q, want %q", prog.AttachTo, "socket_connect")
	}
}

func TestSocketSendmsgProgramPresent(t *testing.T) {
	spec, err := loadAudit()
	if err != nil {
		t.Fatalf("loadAudit: %v", err)
	}

	prog, ok := spec.Programs["audit_socket_sendmsg"]
	if !ok {
		t.Fatal("audit_socket_sendmsg program spec not found")
	}
	if prog.Type != ebpf.LSM {
		t.Fatalf("audit_socket_sendmsg program type = %v, want %v", prog.Type, ebpf.LSM)
	}
	if prog.AttachTo != "socket_sendmsg" {
		t.Fatalf("audit_socket_sendmsg attach_to = %q, want %q", prog.AttachTo, "socket_sendmsg")
	}
}

func TestRuntimeConfigMapPresent(t *testing.T) {
	spec, err := loadAudit()
	if err != nil {
		t.Fatalf("loadAudit: %v", err)
	}

	runtimeConfig, ok := spec.Maps["runtime_config"]
	if !ok {
		t.Fatal("runtime_config map spec not found")
	}
	if runtimeConfig.Type != ebpf.Array {
		t.Fatalf("runtime_config map type = %v, want %v", runtimeConfig.Type, ebpf.Array)
	}
	if runtimeConfig.MaxEntries != 1 {
		t.Fatalf("runtime_config max_entries = %d, want 1", runtimeConfig.MaxEntries)
	}
	if runtimeConfig.KeySize != 4 {
		t.Fatalf("runtime_config key_size = %d, want 4", runtimeConfig.KeySize)
	}
	if runtimeConfig.ValueSize != 1 {
		t.Fatalf("runtime_config value_size = %d, want 1", runtimeConfig.ValueSize)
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
	if executableNetworkPolicy.Type != ebpf.Hash {
		t.Fatalf("executable_network_policy map type = %v, want %v", executableNetworkPolicy.Type, ebpf.Hash)
	}

	taintedPIDs, ok := spec.Maps["tainted_pids"]
	if !ok {
		t.Fatal("tainted_pids map spec not found")
	}
	if taintedPIDs.Type != ebpf.Hash {
		t.Fatalf("tainted_pids map type = %v, want %v", taintedPIDs.Type, ebpf.Hash)
	}

	processExecutables, ok := spec.Maps["process_executables"]
	if !ok {
		t.Fatal("process_executables map spec not found")
	}
	if processExecutables.Type != ebpf.LRUHash {
		t.Fatalf("process_executables map type = %v, want %v", processExecutables.Type, ebpf.LRUHash)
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
	if watchlistMap.Type != ebpf.Hash {
		t.Fatalf("hostname_watchlist map type = %v, want %v", watchlistMap.Type, ebpf.Hash)
	}

	policyMap, ok := spec.Maps["executable_hostname_policy"]
	if !ok {
		t.Fatal("executable_hostname_policy map spec not found")
	}
	if policyMap.Type != ebpf.Hash {
		t.Fatalf("executable_hostname_policy map type = %v, want %v", policyMap.Type, ebpf.Hash)
	}

	watchPortsMap, ok := spec.Maps["hostname_watch_ports"]
	if !ok {
		t.Fatal("hostname_watch_ports map spec not found")
	}
	if watchPortsMap.Type != ebpf.Hash {
		t.Fatalf("hostname_watch_ports map type = %v, want %v", watchPortsMap.Type, ebpf.Hash)
	}

	policyPortsMap, ok := spec.Maps["executable_hostname_port_policies"]
	if !ok {
		t.Fatal("executable_hostname_port_policies map spec not found")
	}
	if policyPortsMap.Type != ebpf.Hash {
		t.Fatalf("executable_hostname_port_policies map type = %v, want %v", policyPortsMap.Type, ebpf.Hash)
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
	if pendingCreates.Type != ebpf.LRUHash {
		t.Fatalf("pending_creates map type = %v, want %v", pendingCreates.Type, ebpf.LRUHash)
	}
	if pendingCreates.MaxEntries < 65536 {
		t.Fatalf("pending_creates max_entries = %d, want at least 65536", pendingCreates.MaxEntries)
	}
	if pendingCreates.ValueSize != 260 {
		t.Fatalf("pending_creates value_size = %d, want 260", pendingCreates.ValueSize)
	}

	for progName, wantAttach := range map[string]string{
		"audit_sys_enter": "sys_enter",
		"audit_sys_exit":  "sys_exit",
	} {
		prog, ok := spec.Programs[progName]
		if !ok {
			t.Fatalf("%s program spec not found", progName)
		}
		if prog.Type != ebpf.Tracing {
			t.Fatalf("%s program type = %v, want %v", progName, prog.Type, ebpf.Tracing)
		}
		if prog.AttachTo != wantAttach {
			t.Fatalf("%s attach_to = %q, want %q", progName, prog.AttachTo, wantAttach)
		}
	}
}

func TestNoTracefsTracepointPrograms(t *testing.T) {
	spec, err := loadAudit()
	if err != nil {
		t.Fatalf("loadAudit: %v", err)
	}
	for name, prog := range spec.Programs {
		if prog.Type == ebpf.TracePoint {
			t.Errorf("program %s uses ebpf.TracePoint (requires tracefs /sys/kernel/tracing access); use tp_btf (ebpf.Tracing) instead", name)
		}
	}

	data, err := os.ReadFile(filepath.Join("loader.go"))
	if err != nil {
		t.Fatalf("ReadFile(loader.go): %v", err)
	}
	if strings.Contains(string(data), "link.Tracepoint(") {
		t.Fatal("loader.go must not use link.Tracepoint (fails when /sys/kernel/tracing is 0700 root:root)")
	}
}

func TestForkPropagationMapAndProgramPresent(t *testing.T) {
	spec, err := loadAudit()
	if err != nil {
		t.Fatalf("loadAudit: %v", err)
	}

	forkEvents, ok := spec.Maps["fork_events"]
	if !ok {
		t.Fatal("fork_events map spec not found")
	}
	if forkEvents.Type != ebpf.RingBuf {
		t.Fatalf("fork_events map type = %v, want %v", forkEvents.Type, ebpf.RingBuf)
	}

	prog, ok := spec.Programs["audit_process_fork"]
	if !ok {
		t.Fatal("audit_process_fork program spec not found")
	}
	if prog.Type != ebpf.Tracing {
		t.Fatalf("audit_process_fork program type = %v, want %v", prog.Type, ebpf.Tracing)
	}
}

func TestAuditSourceDoesNotGateDNSObservationsOnServicePort(t *testing.T) {
	sourcePath := filepath.Join("audit.c")
	data, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", sourcePath, err)
	}

	source := string(data)
	if strings.Contains(source, "if (pending->port != 0 && pending->host[0] != 0)") {
		t.Fatal("audit_getaddrinfo_ret still suppresses DNS observations when libc omits the service port")
	}
}

func TestAuditSourceTracksExecutableIdentityAtExecForNetworkEnforcement(t *testing.T) {
	sourcePath := filepath.Join("audit.c")
	data, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", sourcePath, err)
	}

	source := string(data)
	requiredFragments := []string{
		"process_executables SEC(\".maps\")",
		"bpf_map_update_elem(&process_executables",
		"bpf_map_delete_elem(&process_executables",
		"bpf_map_lookup_elem(&process_executables",
	}
	for _, fragment := range requiredFragments {
		if !strings.Contains(source, fragment) {
			t.Fatalf("audit.c missing fragment %q", fragment)
		}
	}
}

func TestAuditSourceNewInvariants(t *testing.T) {
	sourcePath := filepath.Join("audit.c")
	data, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", sourcePath, err)
	}

	source := string(data)
	requiredFragments := []string{
		"normalize_ipv4_mapped_ipv6(&family, addr)",
		"bpf_map_lookup_elem(&executable_file_policy, &exact_key)",
		"bpf_map_lookup_elem(&executable_file_policy, &wildcard_key)",
		"BPF_CORE_READ(task, signal)",
		"BPF_CORE_READ(sig, live.counter)",
		"bpf_map_delete_elem(&tainted_pids, &tgid)",
		"if (parent_tgid == child_tgid)\n        return 0;",
		"for (int i = 0; i < 16; i++)",
	}
	for _, fragment := range requiredFragments {
		if !strings.Contains(source, fragment) {
			t.Fatalf("audit.c missing fragment %q", fragment)
		}
	}
}

func extractCFunctionBody(t *testing.T, source, signature string) string {
	t.Helper()
	idx := strings.Index(source, signature)
	if idx < 0 {
		t.Fatalf("function %q not found in audit.c", signature)
	}
	rest := source[idx:]
	openIdx := strings.Index(rest, "{")
	if openIdx < 0 {
		t.Fatalf("opening brace for %q not found", signature)
	}
	depth := 0
	for i := openIdx; i < len(rest); i++ {
		switch rest[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return rest[openIdx : i+1]
			}
		}
	}
	t.Fatalf("closing brace for %q not found", signature)
	return ""
}

func stripCLineComments(s string) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		if idx := strings.Index(line, "//"); idx >= 0 {
			lines[i] = line[:idx]
		}
	}
	return strings.Join(lines, "\n")
}

func TestAuditSourceDNSNeverMintsAllowOrWatch(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("audit.c"))
	if err != nil {
		t.Fatalf("ReadFile(audit.c): %v", err)
	}
	source := string(data)

	applyBody := stripCLineComments(extractCFunctionBody(t, source, "static __always_inline void apply_dns_result_policy("))
	if strings.Contains(applyBody, "network_watchlist") {
		t.Fatal("apply_dns_result_policy must never insert untrusted getaddrinfo results into network_watchlist")
	}
	if strings.Contains(applyBody, "DECISION_ALLOW") {
		t.Fatal("apply_dns_result_policy must never mint DECISION_ALLOW policies from untrusted getaddrinfo results")
	}
	for _, want := range []string{
		"decision && *decision == DECISION_DENY",
		"entry.decision != DECISION_DENY",
		"emit_dns_lookup_event(",
	} {
		if !strings.Contains(applyBody, want) {
			t.Fatalf("apply_dns_result_policy missing %q", want)
		}
	}

	retBody := stripCLineComments(extractCFunctionBody(t, source, "int audit_getaddrinfo_ret("))
	if strings.Contains(retBody, "network_watchlist") {
		t.Fatal("audit_getaddrinfo_ret must never write to network_watchlist")
	}
	if strings.Contains(retBody, "DECISION_ALLOW") {
		t.Fatal("audit_getaddrinfo_ret must never reference DECISION_ALLOW")
	}
}

func TestAuditSourceTaintPrecedesNetworkWatchlist(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("audit.c"))
	if err != nil {
		t.Fatalf("ReadFile(audit.c): %v", err)
	}
	source := string(data)

	body := extractCFunctionBody(t, source, "static __always_inline int check_network_access(")
	// Skip the early `if (paused)` block to inspect active enforcement precedence.
	afterPaused := strings.Index(body, "int is_public =")
	if afterPaused < 0 {
		t.Fatal("check_network_access missing is_public calculation")
	}
	active := body[afterPaused:]

	taintIdx := strings.Index(active, "bpf_map_lookup_elem(&tainted_pids, &tgid)")
	watchIdx := strings.Index(active, "bpf_map_lookup_elem(&network_watchlist, &watch_key)")
	if taintIdx < 0 {
		t.Fatal("check_network_access missing tainted_pids lookup")
	}
	if watchIdx < 0 {
		t.Fatal("check_network_access missing network_watchlist lookup")
	}
	if taintIdx >= watchIdx {
		t.Fatalf("tainted_pids check (offset %d) must precede network_watchlist check (offset %d)", taintIdx, watchIdx)
	}
}

func TestAuditSourceIMDSAndAddrlenValidation(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("audit.c"))
	if err != nil {
		t.Fatalf("ReadFile(audit.c): %v", err)
	}
	source := string(data)

	ipv4Body := extractCFunctionBody(t, source, "static __always_inline int is_public_ipv4(")
	imdsIdx := strings.Index(ipv4Body, "addr[0] == 169 && addr[1] == 254 && addr[2] == 169 && addr[3] == 254")
	linkLocalIdx := strings.Index(ipv4Body, "if (addr[0] == 169 && addr[1] == 254)\n        return false;")
	if imdsIdx < 0 {
		t.Fatal("is_public_ipv4 missing IMDS 169.254.169.254 check")
	}
	if linkLocalIdx < 0 {
		t.Fatal("is_public_ipv4 missing link-local 169.254.0.0/16 check")
	}
	if imdsIdx >= linkLocalIdx {
		t.Fatalf("IMDS 169.254.169.254 check (offset %d) must precede link-local check (offset %d)", imdsIdx, linkLocalIdx)
	}

	sockaddrBody := extractCFunctionBody(t, source, "static __always_inline int check_sockaddr_access(")
	for _, want := range []string{
		"addrlen < (int)sizeof(struct sockaddr_in)",
		"addrlen < (int)sizeof(struct sockaddr_in6)",
	} {
		if !strings.Contains(sockaddrBody, want) {
			t.Fatalf("check_sockaddr_access missing addrlen validation %q", want)
		}
	}

	connectBody := extractCFunctionBody(t, source, "int BPF_PROG(audit_socket_connect,")
	sendmsgBody := extractCFunctionBody(t, source, "int BPF_PROG(audit_socket_sendmsg,")
	for name, body := range map[string]string{
		"audit_socket_connect": connectBody,
		"audit_socket_sendmsg": sendmsgBody,
	} {
		if !strings.Contains(body, "if (ret != 0)\n        return ret;") {
			t.Fatalf("%s missing previous LSM ret check", name)
		}
		if !strings.Contains(body, "is_enforcement_paused()") {
			t.Fatalf("%s missing pause check", name)
		}
		if !strings.Contains(body, "check_sockaddr_access(") {
			t.Fatalf("%s missing shared check_sockaddr_access helper", name)
		}
	}
}

func TestAuditSourceSyncTaintPauseAndDerivedFiles(t *testing.T) {
	if DecisionAllowNoTaint != 3 {
		t.Fatalf("DecisionAllowNoTaint = %d, want 3", DecisionAllowNoTaint)
	}

	data, err := os.ReadFile(filepath.Join("audit.c"))
	if err != nil {
		t.Fatalf("ReadFile(audit.c): %v", err)
	}
	source := string(data)

	if !strings.Contains(source, "#define DECISION_ALLOW_NO_TAINT 3") {
		t.Fatal("audit.c missing #define DECISION_ALLOW_NO_TAINT 3")
	}

	fileOpenBody := extractCFunctionBody(t, source, "int BPF_PROG(audit_file_open,")
	for _, want := range []string{
		"is_enforcement_paused()",
		"O_WRONLY | O_RDWR | O_CREAT | O_TRUNC",
		"(i_mode & S_IFMT) == S_IFREG",
		"bpf_map_update_elem(&sensitive_inodes, &ikey, &one, BPF_ANY)",
		"*decision == DECISION_ALLOW_NO_TAINT",
		"bpf_map_update_elem(&tainted_pids, &tgid, &one, BPF_ANY)",
	} {
		if !strings.Contains(fileOpenBody, want) {
			t.Fatalf("audit_file_open missing %q", want)
		}
	}

	// Verify DECISION_ALLOW_NO_TAINT returns before updating tainted_pids.
	noTaintIdx := strings.Index(fileOpenBody, "*decision == DECISION_ALLOW_NO_TAINT")
	allowIdx := strings.Index(fileOpenBody, "*decision == DECISION_ALLOW)")
	if noTaintIdx < 0 || allowIdx < 0 || noTaintIdx >= allowIdx {
		t.Fatalf("DECISION_ALLOW_NO_TAINT branch must be handled before DECISION_ALLOW")
	}
	noTaintBranch := fileOpenBody[noTaintIdx:allowIdx]
	if strings.Contains(noTaintBranch, "tainted_pids") {
		t.Fatal("DECISION_ALLOW_NO_TAINT branch must not update tainted_pids")
	}
}

func TestAuditSourceParseServicePortBounds(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("audit.c"))
	if err != nil {
		t.Fatalf("ReadFile(audit.c): %v", err)
	}
	source := string(data)

	body := extractCFunctionBody(t, source, "static __always_inline __u16 parse_service_port(")
	for _, want := range []string{
		"__u32 port = 0;",
		"if (port > 65535)",
		"if (buf[5] != 0)",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("parse_service_port missing overflow guard %q", want)
		}
	}
}

func TestLoaderContractAndCleanup(t *testing.T) {
	var _ func(*Loader, bool) error = (*Loader).SetEnforcementPaused
	var _ uint8 = DecisionAllowNoTaint

	data, err := os.ReadFile(filepath.Join("loader.go"))
	if err != nil {
		t.Fatalf("ReadFile(loader.go): %v", err)
	}
	source := string(data)
	for _, want := range []string{
		"l.objs.AuditSocketSendmsg",
		"l.sendmsgLSMLink",
		"l.objs.RuntimeConfig.Update(uint32(0), val, ebpf.UpdateAny)",
		"!errors.Is(err, ebpf.ErrKeyNotExist)",
	} {
		if !strings.Contains(source, want) {
			t.Fatalf("loader.go missing %q", want)
		}
	}
}

func TestLoaderKeyHelpers(t *testing.T) {
	if got := tgidFromPIDTgid((1234 << 32) | 5678); got != 1234 {
		t.Fatalf("tgidFromPIDTgid(packed) = %d, want 1234", got)
	}
	if got := tgidFromPIDTgid(4321); got != 4321 {
		t.Fatalf("tgidFromPIDTgid(low32) = %d, want 4321", got)
	}

	pk := policyKey(42, 7, 99)
	if pk.Tgid != 42 || pk.Dev != 7 || pk.Inode != 99 {
		t.Fatalf("policyKey = %+v, want {Tgid:42 Dev:7 Inode:99}", pk)
	}

	efk := executableFilePolicyKey(1, 2, 3, 4)
	if efk.ExeDev != 1 || efk.ExeInode != 2 || efk.FileDev != 3 || efk.FileInode != 4 {
		t.Fatalf("executableFilePolicyKey = %+v, want {ExeDev:1 FileDev:3 ExeInode:2 FileInode:4}", efk)
	}
}

func TestAllBPFProgramsHaveNoUnsatisfiedCalls(t *testing.T) {
	spec, err := loadAudit()
	if err != nil {
		t.Fatalf("loadAudit: %v", err)
	}
	if len(spec.Programs) == 0 {
		t.Fatal("expected at least one BPF program in audit spec")
	}

	for name, prog := range spec.Programs {
		definedSymbols := make(map[string]struct{})
		for _, ins := range prog.Instructions {
			if sym := ins.Symbol(); sym != "" {
				definedSymbols[sym] = struct{}{}
			}
		}

		for i, ins := range prog.Instructions {
			ref := ins.Reference()
			if ins.IsFunctionCall() || (ins.OpCode.JumpOp() == asm.Call && ref != "") {
				if ref == "" {
					t.Errorf("program %s: insn %d has pseudo-call with empty symbol reference", name, i)
					continue
				}
				if _, ok := definedSymbols[ref]; !ok {
					t.Errorf("program %s: insn %d has unsatisfied Call reference to external symbol %q", name, i, ref)
				}
			}
			if ref == "memcpy" || ref == "memset" || ref == "memmove" {
				t.Errorf("program %s: insn %d references disallowed libc symbol %q", name, i, ref)
			}
		}
	}

	elfFile, err := elf.NewFile(bytes.NewReader(_AuditBytes))
	if err != nil {
		t.Fatalf("elf.NewFile(_AuditBytes): %v", err)
	}
	defer elfFile.Close()

	syms, err := elfFile.Symbols()
	if err != nil {
		t.Fatalf("elfFile.Symbols(): %v", err)
	}
	for _, sym := range syms {
		if sym.Section == elf.SHN_UNDEF && sym.Name != "" {
			t.Errorf("embedded BPF ELF has undefined external symbol %q", sym.Name)
		}
	}
}

func TestParseKernelReleaseVersionCode(t *testing.T) {
	tests := []struct {
		release string
		want    uint32
		ok      bool
	}{
		{release: "7.3.6-arch1-1", want: (7 << 16) | (3 << 8) | 6, ok: true},
		{release: "6.8.0-45-generic", want: (6 << 16) | (8 << 8) | 0, ok: true},
		{release: "6.12.300-custom", want: (6 << 16) | (12 << 8) | 255, ok: true},
		{release: "5.15", want: (5 << 16) | (15 << 8) | 0, ok: true},
		{release: "0.0.0", want: 0, ok: false},
		{release: "", want: 0, ok: false},
		{release: "invalid", want: 0, ok: false},
	}

	for _, tc := range tests {
		got, ok := parseKernelReleaseVersionCode(tc.release)
		if ok != tc.ok || got != tc.want {
			t.Errorf("parseKernelReleaseVersionCode(%q) = (0x%x, %v), want (0x%x, %v)", tc.release, got, ok, tc.want, tc.ok)
		}
	}
}

func TestPopulateKprobeKernelVersions(t *testing.T) {
	spec, err := loadAudit()
	if err != nil {
		t.Fatalf("loadAudit: %v", err)
	}

	kv := currentKernelVersionCode()
	if kv == 0 || kv == magicKernelVersion {
		t.Fatalf("currentKernelVersionCode() = 0x%x, want valid non-zero kernel version", kv)
	}

	populateKprobeKernelVersions(spec, kv)

	kprobeCount := 0
	for name, prog := range spec.Programs {
		if prog.Type == ebpf.Kprobe {
			kprobeCount++
			if prog.KernelVersion != kv {
				t.Errorf("kprobe program %s KernelVersion = 0x%x, want 0x%x", name, prog.KernelVersion, kv)
			}
		} else if prog.KernelVersion != 0 {
			t.Errorf("non-kprobe program %s KernelVersion = 0x%x, want 0", name, prog.KernelVersion)
		}
	}
	if kprobeCount != 2 {
		t.Fatalf("expected 2 kprobe/uprobe programs, found %d", kprobeCount)
	}
}

func TestKernelBTFLoadsCleanly(t *testing.T) {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		t.Skipf("kernel BTF not available: %v", err)
	}
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		t.Fatalf("btf.LoadKernelSpec(): %v", err)
	}
	if spec == nil {
		t.Fatal("expected non-nil kernel BTF spec")
	}
}

func TestDaemonPIDMapAndSelfExclusion(t *testing.T) {
	var _ func(*Loader, uint32) error = (*Loader).SetDaemonPID

	spec, err := loadAudit()
	if err != nil {
		t.Fatalf("loadAudit(): %v", err)
	}
	daemonPIDMap, ok := spec.Maps["daemon_pid"]
	if !ok {
		t.Fatal("daemon_pid map spec not found")
	}
	if daemonPIDMap.Type != ebpf.Array || daemonPIDMap.MaxEntries != 1 || daemonPIDMap.KeySize != 4 || daemonPIDMap.ValueSize != 4 {
		t.Fatalf("unexpected daemon_pid map spec: type=%v max=%d key=%d val=%d",
			daemonPIDMap.Type, daemonPIDMap.MaxEntries, daemonPIDMap.KeySize, daemonPIDMap.ValueSize)
	}

	data, err := os.ReadFile(filepath.Join("audit.c"))
	if err != nil {
		t.Fatalf("ReadFile(audit.c): %v", err)
	}
	source := string(data)
	for _, fn := range []string{
		"int BPF_PROG(audit_file_open,",
		"static __always_inline int check_network_access(",
		"int audit_getaddrinfo(",
		"int BPF_PROG(audit_process_fork,",
	} {
		body := extractCFunctionBody(t, source, fn)
		if !strings.Contains(body, "is_daemon_tgid(") {
			t.Fatalf("%s missing is_daemon_tgid() self-exclusion check", fn)
		}
	}

	connectBody := extractCFunctionBody(t, source, "int BPF_PROG(audit_socket_connect,")
	if !strings.Contains(connectBody, "SOCK_DGRAM") {
		t.Fatal("audit_socket_connect missing SOCK_DGRAM port-0 route probe exemption")
	}

	emitBody := extractCFunctionBody(t, source, "static __always_inline void emit_audit_event(")
	if !strings.Contains(emitBody, "bpf_d_path(&file->f_path, e->path, sizeof(e->path))") {
		t.Fatal("emit_audit_event missing bpf_d_path() path resolution")
	}
}
