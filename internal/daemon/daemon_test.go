package daemon

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/victortrac/narc/internal/bpf"
	"github.com/victortrac/narc/internal/config"
	"github.com/victortrac/narc/internal/events"
	"github.com/victortrac/narc/internal/taint"
	"github.com/victortrac/narc/internal/userctx"
	"github.com/victortrac/narc/internal/watchlist"
	"gopkg.in/yaml.v3"
)

func TestNewDaemonCreatesConfig(t *testing.T) {
	dir := t.TempDir()
	d, err := New(Options{ConfigDir: dir, NoBPF: true})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Shutdown()
	if d.config.Port != 8844 {
		t.Errorf("wrong port: got %d, want 8844", d.config.Port)
	}
	if d.token == "" {
		t.Error("empty token")
	}
}

func TestNewDaemonUsesSystemResolverForWatchlistDNS(t *testing.T) {
	dir := t.TempDir()
	d, err := New(Options{ConfigDir: dir, NoBPF: true})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Shutdown()

	if _, ok := d.dnsResolver.(*net.Resolver); !ok {
		t.Fatalf("dnsResolver type = %T, want *net.Resolver so watchlist DNS matches local system resolution", d.dnsResolver)
	}
}

func TestSetEnforcementPausedNotifiesSubscribers(t *testing.T) {
	eventCh := make(chan events.Event, 10)
	processor := events.NewProcessor(eventCh, 5*time.Second, 10000)
	d := &Daemon{
		processor: processor,
	}

	ch := d.Subscribe()

	if err := d.SetEnforcementPaused(true); err != nil {
		t.Fatalf("SetEnforcementPaused(true) error: %v", err)
	}

	select {
	case <-ch:
		// expected
	default:
		t.Fatal("expected subscriber notification after enforcement state change")
	}

	if got := d.LastEnforcementChange(); got != "Enforcement paused" {
		t.Fatalf("LastEnforcementChange() = %q, want %q", got, "Enforcement paused")
	}
}

func TestSetEnforcementPausedLogsStateChange(t *testing.T) {
	prevWriter := log.Writer()
	prevFlags := log.Flags()
	prevPrefix := log.Prefix()
	var logs bytes.Buffer
	log.SetOutput(&logs)
	log.SetFlags(0)
	log.SetPrefix("")
	defer func() {
		log.SetOutput(prevWriter)
		log.SetFlags(prevFlags)
		log.SetPrefix(prevPrefix)
	}()

	d := &Daemon{}
	if err := d.SetEnforcementPaused(true); err != nil {
		t.Fatalf("SetEnforcementPaused(true) error: %v", err)
	}

	if got := logs.String(); !strings.Contains(got, "info: Enforcement paused") {
		t.Fatalf("logs = %q, want info log for paused enforcement", got)
	}
}

func TestSetEnforcementPausedDoesNotEmitChangeMessageWhenStateIsUnchanged(t *testing.T) {
	prevWriter := log.Writer()
	prevFlags := log.Flags()
	prevPrefix := log.Prefix()
	var logs bytes.Buffer
	log.SetOutput(&logs)
	log.SetFlags(0)
	log.SetPrefix("")
	defer func() {
		log.SetOutput(prevWriter)
		log.SetFlags(prevFlags)
		log.SetPrefix(prevPrefix)
	}()

	d := &Daemon{enforcementPaused: true}
	if err := d.SetEnforcementPaused(true); err != nil {
		t.Fatalf("SetEnforcementPaused(true) error: %v", err)
	}

	if got := logs.String(); got != "" {
		t.Fatalf("logs = %q, want no new log entry when enforcement state is unchanged", got)
	}
	if got := d.LastEnforcementChange(); got != "" {
		t.Fatalf("LastEnforcementChange() = %q, want empty when nothing changed", got)
	}
}

func TestRefreshProviderCacheRunsInitialRefreshInBackgroundLoop(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})

	d := &Daemon{
		providerRefresh: func(context.Context) error {
			close(started)
			<-release
			return nil
		},
	}

	done := make(chan struct{})
	go func() {
		d.refreshProviderCache(context.Background())
		close(done)
	}()

	select {
	case <-started:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("expected provider refresh loop to perform an immediate refresh")
	}

	close(release)
	select {
	case <-done:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("expected refresh loop to exit after initial refresh when interval is disabled")
	}
}

func TestNewDaemonRestoresPersistedTaintState(t *testing.T) {
	dir := t.TempDir()
	taintState := taint.State{
		BootID: "boot-test",
		DerivedFiles: map[string]taint.DerivedFile{
			"/tmp/derived.secret": {
				Path:         "/tmp/derived.secret",
				ProviderTags: []string{"aws"},
				CreatedByPID: 42,
				CreatedAt:    time.Unix(1710000000, 0).UTC(),
				TaintReason:  "created by tainted pid 42",
			},
		},
	}
	data, err := json.MarshalIndent(taintState, "", "  ")
	if err != nil {
		t.Fatalf("MarshalIndent() error: %v", err)
	}
	if err := os.WriteFile(config.TaintStatePath(dir), data, 0644); err != nil {
		t.Fatalf("WriteFile(taint-state.json) error: %v", err)
	}

	d, err := New(Options{ConfigDir: dir, NoBPF: true})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Shutdown()

	state := d.taintGraph.State()
	if len(state.DerivedFiles) != 1 {
		t.Fatalf("expected 1 derived file in restored taint state, got %d", len(state.DerivedFiles))
	}
	if _, ok := state.DerivedFiles["/tmp/derived.secret"]; !ok {
		t.Fatal("expected persisted derived file to be restored")
	}
}

func TestNewDaemonMovesOldLiveProcessesToHistoryOnBootChange(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1710000000, 0).UTC()
	taintState := taint.State{
		BootID: "stale-boot-id",
		LiveProcesses: map[uint32]taint.LiveProcess{
			42: {
				PID:           42,
				Executable:    "/usr/bin/curl",
				ProviderTags:  []string{"aws"},
				TaintReason:   "read ~/.aws/credentials",
				FirstSeenAt:   now,
				LastUpdatedAt: now,
			},
		},
		DerivedFiles: map[string]taint.DerivedFile{
			"/tmp/derived.secret": {
				Path:         "/tmp/derived.secret",
				ProviderTags: []string{"aws"},
				CreatedByPID: 42,
				CreatedAt:    now,
				TaintReason:  "created by tainted pid 42",
			},
		},
	}
	data, err := json.MarshalIndent(taintState, "", "  ")
	if err != nil {
		t.Fatalf("MarshalIndent() error: %v", err)
	}
	if err := os.WriteFile(config.TaintStatePath(dir), data, 0644); err != nil {
		t.Fatalf("WriteFile(taint-state.json) error: %v", err)
	}

	d, err := New(Options{ConfigDir: dir, NoBPF: true})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Shutdown()

	state := d.taintGraph.State()
	if len(state.LiveProcesses) != 0 {
		t.Fatalf("expected 0 live processes after boot change, got %d", len(state.LiveProcesses))
	}
	if len(state.HistoricalProcesses) != 1 {
		t.Fatalf("expected 1 historical process after boot change, got %d", len(state.HistoricalProcesses))
	}
	if state.HistoricalProcesses[0].PID != 42 {
		t.Fatalf("historical PID = %d, want 42", state.HistoricalProcesses[0].PID)
	}
	if _, ok := state.DerivedFiles["/tmp/derived.secret"]; !ok {
		t.Fatal("expected derived files to survive boot-aware restore")
	}
}

func TestNewDaemonPrunesDeadLiveProcessesOnCurrentBoot(t *testing.T) {
	dir := t.TempDir()
	bootID := readCurrentBootIDForTest(t)
	now := time.Unix(1710000000, 0).UTC()
	const deadPID = ^uint32(0)

	taintState := taint.State{
		BootID: bootID,
		LiveProcesses: map[uint32]taint.LiveProcess{
			deadPID: {
				PID:           deadPID,
				Executable:    "/usr/bin/python3",
				ProviderTags:  []string{"gcp"},
				TaintReason:   "read gcp service account",
				FirstSeenAt:   now,
				LastUpdatedAt: now,
			},
		},
	}
	data, err := json.MarshalIndent(taintState, "", "  ")
	if err != nil {
		t.Fatalf("MarshalIndent() error: %v", err)
	}
	if err := os.WriteFile(config.TaintStatePath(dir), data, 0644); err != nil {
		t.Fatalf("WriteFile(taint-state.json) error: %v", err)
	}

	d, err := New(Options{ConfigDir: dir, NoBPF: true})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Shutdown()

	state := d.taintGraph.State()
	if len(state.LiveProcesses) != 0 {
		t.Fatalf("expected dead live process to be pruned, got %d live processes", len(state.LiveProcesses))
	}
	if len(state.HistoricalProcesses) != 1 {
		t.Fatalf("expected pruned process to move to history, got %d historical processes", len(state.HistoricalProcesses))
	}
	if state.HistoricalProcesses[0].PID != deadPID {
		t.Fatalf("historical PID = %d, want %d", state.HistoricalProcesses[0].PID, deadPID)
	}
}

func readCurrentBootIDForTest(t *testing.T) string {
	t.Helper()

	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatalf("ReadFile(boot_id) error: %v", err)
	}
	return strings.TrimSpace(string(data))
}

func TestResolveInodePathDistinguishesHighBitInodes(t *testing.T) {
	const dev = uint32(7)

	lowInode := uint64(1)
	highInode := uint64(1<<32 | 1)

	d := &Daemon{
		inodeCache: map[inodeCacheKey]string{
			newInodeCacheKey(dev, lowInode):  "/tmp/low",
			newInodeCacheKey(dev, highInode): "/tmp/high",
		},
	}

	if got := d.resolveInodePath(dev, lowInode); got != "/tmp/low" {
		t.Fatalf("resolveInodePath(low) = %q, want %q", got, "/tmp/low")
	}

	if got := d.resolveInodePath(dev, highInode); got != "/tmp/high" {
		t.Fatalf("resolveInodePath(high) = %q, want %q", got, "/tmp/high")
	}
}

func TestParseAuditEventIncludesDecision(t *testing.T) {
	var buf bytes.Buffer
	write := func(v any) {
		if err := binary.Write(&buf, nativeEndian, v); err != nil {
			t.Fatalf("binary.Write(%T): %v", v, err)
		}
	}

	write(uint32(42))
	write(uint32(43))
	write(uint32(1000))
	write(uint32(34))
	write(uint64(183187))
	write(uint32(2))

	comm := make([]byte, 16)
	copy(comm, "cat")
	if _, err := buf.Write(comm); err != nil {
		t.Fatalf("buf.Write(comm): %v", err)
	}

	e := parseAuditEvent(buf.Bytes())
	if e.PID != 42 {
		t.Fatalf("PID = %d, want 42", e.PID)
	}
	if e.TGID != 43 {
		t.Fatalf("TGID = %d, want 43", e.TGID)
	}
	if e.Dev != 34 {
		t.Fatalf("Dev = %d, want 34", e.Dev)
	}
	if e.Inode != 183187 {
		t.Fatalf("Inode = %d, want 183187", e.Inode)
	}
	if e.Decision != "denied" {
		t.Fatalf("Decision = %q, want %q", e.Decision, "denied")
	}
	if e.Comm != "cat" {
		t.Fatalf("Comm = %q, want %q", e.Comm, "cat")
	}

	pathBytes := make([]byte, 256)
	copy(pathBytes, "/tmp/derived.pyc")
	if _, err := buf.Write(pathBytes); err != nil {
		t.Fatalf("buf.Write(path): %v", err)
	}
	eWithPath := parseAuditEvent(buf.Bytes())
	if eWithPath.FilePath != "/tmp/derived.pyc" {
		t.Fatalf("FilePath = %q, want %q", eWithPath.FilePath, "/tmp/derived.pyc")
	}

	d := &Daemon{inodeCache: make(map[inodeCacheKey]string)}
	if got := d.resolveAuditFilePath(34, 183187, "/tmp/derived.pyc"); got != "/tmp/derived.pyc" {
		t.Fatalf("resolveAuditFilePath() = %q, want %q", got, "/tmp/derived.pyc")
	}
	if got := d.resolveInodePath(34, 183187); got != "/tmp/derived.pyc" {
		t.Fatalf("resolveInodePath() after caching = %q, want %q", got, "/tmp/derived.pyc")
	}
	if got := d.resolveAuditFilePath(34, 999999, ""); got != "inode:34:999999" {
		t.Fatalf("resolveAuditFilePath() empty fallback = %q, want %q", got, "inode:34:999999")
	}
}

func TestParseNetworkEventIncludesDestination(t *testing.T) {
	var buf bytes.Buffer
	write := func(v any) {
		if err := binary.Write(&buf, nativeEndian, v); err != nil {
			t.Fatalf("binary.Write(%T): %v", v, err)
		}
	}

	write(uint32(42))
	write(uint32(43))
	write(uint32(1000))
	write(uint32(0))
	write(uint16(2))
	write(uint16(443))

	addr := make([]byte, 16)
	copy(addr, []byte{8, 8, 8, 8})
	if _, err := buf.Write(addr); err != nil {
		t.Fatalf("buf.Write(addr): %v", err)
	}

	comm := make([]byte, 16)
	copy(comm, "curl")
	if _, err := buf.Write(comm); err != nil {
		t.Fatalf("buf.Write(comm): %v", err)
	}

	e := parseNetworkEvent(buf.Bytes())
	if e.PID != 42 {
		t.Fatalf("PID = %d, want 42", e.PID)
	}
	if e.TGID != 43 {
		t.Fatalf("TGID = %d, want 43", e.TGID)
	}
	if e.DestinationIP != "8.8.8.8" {
		t.Fatalf("DestinationIP = %q, want %q", e.DestinationIP, "8.8.8.8")
	}
	if e.DestinationPort != 443 {
		t.Fatalf("DestinationPort = %d, want 443", e.DestinationPort)
	}
	if e.Type != events.NetworkConnect {
		t.Fatalf("Type = %v, want %v", e.Type, events.NetworkConnect)
	}
}

func TestParseDNSLookupEventIncludesHostname(t *testing.T) {
	var buf bytes.Buffer
	write := func(v any) {
		if err := binary.Write(&buf, nativeEndian, v); err != nil {
			t.Fatalf("binary.Write(%T): %v", v, err)
		}
	}

	write(uint32(42))
	write(uint32(43))
	write(uint32(1000))
	write(uint16(0))

	addr := make([]byte, 16)
	if _, err := buf.Write(addr); err != nil {
		t.Fatalf("buf.Write(addr): %v", err)
	}

	host := make([]byte, 256)
	copy(host, "api.openai.com")
	if _, err := buf.Write(host); err != nil {
		t.Fatalf("buf.Write(host): %v", err)
	}

	comm := make([]byte, 16)
	copy(comm, "curl")
	if _, err := buf.Write(comm); err != nil {
		t.Fatalf("buf.Write(comm): %v", err)
	}

	e := parseDNSLookupEvent(buf.Bytes())
	if e.PID != 42 {
		t.Fatalf("PID = %d, want 42", e.PID)
	}
	if e.TGID != 43 {
		t.Fatalf("TGID = %d, want 43", e.TGID)
	}
	if e.Host != "api.openai.com" {
		t.Fatalf("Host = %q, want %q", e.Host, "api.openai.com")
	}
	if e.Comm != "curl" {
		t.Fatalf("Comm = %q, want %q", e.Comm, "curl")
	}
	if e.Address.IsValid() {
		t.Fatalf("Address = %q, want invalid", e.Address.String())
	}
}

func TestParseDNSLookupEventIncludesResolvedAddress(t *testing.T) {
	var buf bytes.Buffer
	write := func(v any) {
		if err := binary.Write(&buf, nativeEndian, v); err != nil {
			t.Fatalf("binary.Write(%T): %v", v, err)
		}
	}

	write(uint32(42))
	write(uint32(43))
	write(uint32(1000))
	write(uint16(2))

	addr := make([]byte, 16)
	copy(addr, []byte{140, 82, 113, 3})
	if _, err := buf.Write(addr); err != nil {
		t.Fatalf("buf.Write(addr): %v", err)
	}

	host := make([]byte, 256)
	copy(host, "github.com")
	if _, err := buf.Write(host); err != nil {
		t.Fatalf("buf.Write(host): %v", err)
	}

	comm := make([]byte, 16)
	copy(comm, "curl")
	if _, err := buf.Write(comm); err != nil {
		t.Fatalf("buf.Write(comm): %v", err)
	}

	e := parseDNSLookupEvent(buf.Bytes())
	if e.PID != 42 {
		t.Fatalf("PID = %d, want 42", e.PID)
	}
	if e.TGID != 43 {
		t.Fatalf("TGID = %d, want 43", e.TGID)
	}
	if e.Host != "github.com" {
		t.Fatalf("Host = %q, want %q", e.Host, "github.com")
	}
	if e.Comm != "curl" {
		t.Fatalf("Comm = %q, want %q", e.Comm, "curl")
	}

	value := reflect.ValueOf(e)
	addressField := value.FieldByName("Address")
	if !addressField.IsValid() {
		t.Fatal("expected dnsLookupEvent to expose the resolved address")
	}
	address, ok := addressField.Interface().(netip.Addr)
	if !ok {
		t.Fatalf("Address field type = %T, want netip.Addr", addressField.Interface())
	}
	if !address.IsValid() {
		t.Fatal("expected resolved address to be populated")
	}
	if address.String() != "140.82.113.3" {
		t.Fatalf("Address = %q, want %q", address.String(), "140.82.113.3")
	}
}

func TestParseCreateEventIncludesPath(t *testing.T) {
	var buf bytes.Buffer
	write := func(v any) {
		if err := binary.Write(&buf, nativeEndian, v); err != nil {
			t.Fatalf("binary.Write(%T): %v", v, err)
		}
	}

	write(uint32(42))
	write(uint32(43))
	write(uint32(1000))

	path := make([]byte, 256)
	copy(path, "/tmp/export.txt")
	if _, err := buf.Write(path); err != nil {
		t.Fatalf("buf.Write(path): %v", err)
	}

	comm := make([]byte, 16)
	copy(comm, "python3")
	if _, err := buf.Write(comm); err != nil {
		t.Fatalf("buf.Write(comm): %v", err)
	}

	e := parseCreateEvent(buf.Bytes())
	if e.PID != 42 {
		t.Fatalf("PID = %d, want 42", e.PID)
	}
	if e.UID != 1000 {
		t.Fatalf("UID = %d, want 1000", e.UID)
	}
	if e.FilePath != "/tmp/export.txt" {
		t.Fatalf("FilePath = %q, want %q", e.FilePath, "/tmp/export.txt")
	}
	if e.Type != events.FileCreate {
		t.Fatalf("Type = %v, want %v", e.Type, events.FileCreate)
	}
}

type fakeLoader struct {
	mu                            sync.Mutex
	added                         []inodeCacheKey
	removed                       []inodeCacheKey
	filePolicies                  []fakeFilePolicy
	deletedFilePolicies           []fakeDeletedFilePolicy
	deletedPolicies               []uint64
	executableFilePolicies        []fakeExecutableFilePolicy
	deletedExecutableFilePolicies []fakeExecutableFilePolicyKey
	taintedPIDs                   []uint32
	removedTainted                []uint32
	removeTaintedErr              error
	networkPolicies               []fakeNetworkPolicy
	removedNetworks               []uint32
	executableNetPolicies         []fakeExecutableNetworkPolicy
	networkWatchlist              []fakeWatchedNetwork
	hostnamePolicyTemplates       []fakeHostnamePolicyTemplate
	hostnamePortPolicies          []fakeHostnamePortPolicyTemplate
	enforcementPausedCalls        []bool
}

type fakeFilePolicy struct {
	tgid     uint32
	pidTgid  uint64
	dev      uint32
	inode    uint64
	decision uint8
}

type fakeDeletedFilePolicy struct {
	tgid  uint32
	dev   uint32
	inode uint64
}

type fakeExecutableFilePolicy struct {
	exeDev    uint32
	exeInode  uint64
	fileDev   uint32
	fileInode uint64
	decision  uint8
}

type fakeExecutableFilePolicyKey struct {
	exeDev    uint32
	exeInode  uint64
	fileDev   uint32
	fileInode uint64
}

type fakeNetworkPolicy struct {
	tgid     uint32
	family   uint16
	ip       string
	port     uint16
	decision uint8
}

type fakeExecutableNetworkPolicy struct {
	dev      uint32
	inode    uint64
	family   uint16
	ip       string
	port     uint16
	decision uint8
}

type fakeWatchedNetwork struct {
	family uint16
	ip     string
	port   uint16
}

type fakeHostnamePolicyTemplate struct {
	dev      uint32
	inode    uint64
	host     string
	port     uint16
	decision uint8
}

type fakeHostnamePortPolicyTemplate struct {
	dev     uint32
	inode   uint64
	host    string
	entries []bpf.HostPortDecision
}

func (f *fakeLoader) AddSensitiveInode(dev uint32, inode uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.added = append(f.added, newInodeCacheKey(dev, inode))
	return nil
}

func (f *fakeLoader) RemoveSensitiveInode(dev uint32, inode uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removed = append(f.removed, newInodeCacheKey(dev, inode))
	return nil
}

func (f *fakeLoader) SetFilePolicy(tgid uint32, dev uint32, inode uint64, decision uint8) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.filePolicies = append(f.filePolicies, fakeFilePolicy{
		tgid:     tgid,
		pidTgid:  uint64(tgid) << 32,
		dev:      dev,
		inode:    inode,
		decision: decision,
	})
	return nil
}

func (f *fakeLoader) DeleteFilePolicy(tgid uint32, dev uint32, inode uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletedFilePolicies = append(f.deletedFilePolicies, fakeDeletedFilePolicy{
		tgid:  tgid,
		dev:   dev,
		inode: inode,
	})
	return nil
}

func (f *fakeLoader) SetExecutableFilePolicy(exeDev uint32, exeInode uint64, fileDev uint32, fileInode uint64, decision uint8) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.executableFilePolicies {
		entry := &f.executableFilePolicies[i]
		if entry.exeDev == exeDev && entry.exeInode == exeInode && entry.fileDev == fileDev && entry.fileInode == fileInode {
			entry.decision = decision
			return nil
		}
	}
	f.executableFilePolicies = append(f.executableFilePolicies, fakeExecutableFilePolicy{
		exeDev:    exeDev,
		exeInode:  exeInode,
		fileDev:   fileDev,
		fileInode: fileInode,
		decision:  decision,
	})
	return nil
}

func (f *fakeLoader) DeleteExecutableFilePolicy(exeDev uint32, exeInode uint64, fileDev uint32, fileInode uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletedExecutableFilePolicies = append(f.deletedExecutableFilePolicies, fakeExecutableFilePolicyKey{
		exeDev:    exeDev,
		exeInode:  exeInode,
		fileDev:   fileDev,
		fileInode: fileInode,
	})
	var kept []fakeExecutableFilePolicy
	for _, entry := range f.executableFilePolicies {
		if entry.exeDev == exeDev && entry.exeInode == exeInode && entry.fileDev == fileDev && entry.fileInode == fileInode {
			continue
		}
		kept = append(kept, entry)
	}
	f.executableFilePolicies = kept
	return nil
}

func (f *fakeLoader) SetPolicy(pidTgid uint64, dev uint32, inode uint64, decision uint8) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.filePolicies = append(f.filePolicies, fakeFilePolicy{
		tgid:     uint32(pidTgid >> 32),
		pidTgid:  pidTgid,
		dev:      dev,
		inode:    inode,
		decision: decision,
	})
	return nil
}
func (f *fakeLoader) SetNetworkPolicy(tgid uint32, family uint16, ip string, port uint16, decision uint8) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.networkPolicies = append(f.networkPolicies, fakeNetworkPolicy{
		tgid:     tgid,
		family:   family,
		ip:       ip,
		port:     port,
		decision: decision,
	})
	return nil
}
func (f *fakeLoader) SetExecutableNetworkPolicy(dev uint32, inode uint64, family uint16, ip string, port uint16, decision uint8) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.executableNetPolicies = append(f.executableNetPolicies, fakeExecutableNetworkPolicy{
		dev:      dev,
		inode:    inode,
		family:   family,
		ip:       ip,
		port:     port,
		decision: decision,
	})
	return nil
}
func (f *fakeLoader) DeleteExecutableNetworkPolicy(dev uint32, inode uint64, family uint16, ip string, port uint16) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	var kept []fakeExecutableNetworkPolicy
	for _, entry := range f.executableNetPolicies {
		if entry.dev == dev && entry.inode == inode && entry.family == family && entry.ip == ip && entry.port == port {
			continue
		}
		kept = append(kept, entry)
	}
	f.executableNetPolicies = kept
	return nil
}
func (f *fakeLoader) AddTaintedProcess(tgid uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.taintedPIDs = append(f.taintedPIDs, tgid)
	return nil
}
func (f *fakeLoader) RemoveTaintedProcess(tgid uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removedTainted = append(f.removedTainted, tgid)
	return f.removeTaintedErr
}
func (f *fakeLoader) DeletePoliciesForPID(pidTgid uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletedPolicies = append(f.deletedPolicies, pidTgid)
	return nil
}
func (f *fakeLoader) DeleteNetworkPolicy(tgid uint32, family uint16, ip string, port uint16) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removedNetworks = append(f.removedNetworks, tgid)
	return nil
}
func (f *fakeLoader) DeleteNetworkPoliciesForPID(tgid uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removedNetworks = append(f.removedNetworks, tgid)
	return nil
}
func (f *fakeLoader) SetNetworkWatch(family uint16, ip string, port uint16) error {
	f.networkWatchlist = append(f.networkWatchlist, fakeWatchedNetwork{
		family: family,
		ip:     ip,
		port:   port,
	})
	return nil
}
func (f *fakeLoader) DeleteNetworkWatch(family uint16, ip string, port uint16) error {
	var kept []fakeWatchedNetwork
	for _, entry := range f.networkWatchlist {
		if entry.family == family && entry.ip == ip && entry.port == port {
			continue
		}
		kept = append(kept, entry)
	}
	f.networkWatchlist = kept
	return nil
}
func (f *fakeLoader) SetExecutableHostnamePolicy(dev uint32, inode uint64, host string, port uint16, decision uint8) error {
	f.hostnamePolicyTemplates = append(f.hostnamePolicyTemplates, fakeHostnamePolicyTemplate{
		dev:      dev,
		inode:    inode,
		host:     host,
		port:     port,
		decision: decision,
	})
	return nil
}
func (f *fakeLoader) DeleteExecutableHostnamePolicy(dev uint32, inode uint64, host string, port uint16) error {
	var kept []fakeHostnamePolicyTemplate
	for _, entry := range f.hostnamePolicyTemplates {
		if entry.dev == dev && entry.inode == inode && entry.host == host && entry.port == port {
			continue
		}
		kept = append(kept, entry)
	}
	f.hostnamePolicyTemplates = kept
	return nil
}
func (f *fakeLoader) SetExecutableHostnamePortPolicies(dev uint32, inode uint64, host string, entries []bpf.HostPortDecision) error {
	copied := append([]bpf.HostPortDecision(nil), entries...)
	f.hostnamePortPolicies = append(f.hostnamePortPolicies, fakeHostnamePortPolicyTemplate{
		dev:     dev,
		inode:   inode,
		host:    host,
		entries: copied,
	})
	return nil
}
func (f *fakeLoader) DeleteExecutableHostnamePortPolicies(dev uint32, inode uint64, host string) error {
	var kept []fakeHostnamePortPolicyTemplate
	for _, entry := range f.hostnamePortPolicies {
		if entry.dev == dev && entry.inode == inode && entry.host == host {
			continue
		}
		kept = append(kept, entry)
	}
	f.hostnamePortPolicies = kept
	return nil
}
func (f *fakeLoader) SetEnforcementPaused(paused bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enforcementPausedCalls = append(f.enforcementPausedCalls, paused)
	return nil
}
func (f *fakeLoader) EventReader() (*ringbuf.Reader, error)       { return nil, nil }
func (f *fakeLoader) CreateEventReader() (*ringbuf.Reader, error) { return nil, nil }
func (f *fakeLoader) DNSLookupEventReader() (*ringbuf.Reader, error) {
	return nil, nil
}
func (f *fakeLoader) NetworkEventReader() (*ringbuf.Reader, error) { return nil, nil }
func (f *fakeLoader) ExecEventReader() (*ringbuf.Reader, error)    { return nil, nil }
func (f *fakeLoader) ForkEventReader() (*ringbuf.Reader, error)    { return nil, nil }
func (f *fakeLoader) ExitEventReader() (*ringbuf.Reader, error)    { return nil, nil }
func (f *fakeLoader) Close() error                                 { return nil }

func TestResolveFileAccessDecisionAllowsWatchedFileWithoutPolicy(t *testing.T) {
	dir := t.TempDir()
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}

	loader := &fakeLoader{}
	d := &Daemon{
		store:  store,
		loader: loader,
	}

	event := events.Event{
		PID:        101,
		TGID:       202,
		Dev:        11,
		Inode:      22,
		Executable: "/usr/bin/cat",
		FilePath:   "/etc/shadow",
		Decision:   "pending",
	}

	got := d.resolveFileAccessDecision(event)
	if got.Decision != "allowed" {
		t.Fatalf("Decision = %q, want %q", got.Decision, "allowed")
	}
	if len(loader.filePolicies) != 0 {
		t.Fatalf("SetPolicy() calls = %d, want 0", len(loader.filePolicies))
	}
}

func TestResolveFileAccessDecisionSkipsEnforcementWhenPaused(t *testing.T) {
	dir := t.TempDir()
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	entry, err := store.AddEntry("files", watchlist.WatchlistEntry{Path: "/etc/shadow"})
	if err != nil {
		t.Fatalf("AddEntry() error: %v", err)
	}
	if _, err := store.AddRule("files", entry.ID, watchlist.Rule{
		Executable: "/usr/bin/cat",
		Decision:   "deny",
	}); err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}

	loader := &fakeLoader{}
	d := &Daemon{
		store:             store,
		loader:            loader,
		config:            config.Config{EnforcementPaused: true},
		enforcementPaused: true,
	}

	event := events.Event{
		PID:        101,
		TGID:       202,
		Dev:        11,
		Inode:      22,
		Executable: "/usr/bin/cat",
		FilePath:   "/etc/shadow",
		Decision:   "pending",
	}

	got := d.resolveFileAccessDecision(event)
	if got.Decision != "pending" {
		t.Fatalf("Decision = %q, want %q", got.Decision, "pending")
	}
	if len(loader.filePolicies) != 0 {
		t.Fatalf("SetPolicy() calls = %d, want 0", len(loader.filePolicies))
	}
}

func TestApplyWatchlistCachesHostnameWatchTargetsWithoutResolvingDNS(t *testing.T) {
	loader := &fakeLoader{}
	resolver := &countingNetIPResolver{
		records: map[string][]netip.Addr{"platform.openai.com": {netip.MustParseAddr("104.18.33.45")}},
	}
	d := &Daemon{
		loader:      loader,
		dnsResolver: resolver,
	}

	if err := d.applyWatchlist(watchlist.Watchlist{Network: []watchlist.WatchlistEntry{{Destination: "platform.openai.com:443"}}}); err != nil {
		t.Fatalf("applyWatchlist() error: %v", err)
	}

	if resolver.LookupCount("platform.openai.com") != 0 {
		t.Fatalf("applyWatchlist() performed %d DNS lookups, want 0", resolver.LookupCount("platform.openai.com"))
	}
	if len(loader.networkWatchlist) != 0 {
		t.Fatalf("expected 0 concrete network watchlist entries, got %d", len(loader.networkWatchlist))
	}
	if ports := d.networkWatchHosts["platform.openai.com"]; len(ports) != 1 {
		t.Fatalf("expected hostname watch target for platform.openai.com, got %v", ports)
	}
}

func TestApplyWatchlistSynchronouslyResolvesStoredNetworkPolicyDestinations(t *testing.T) {
	dir := t.TempDir()
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	entry, _, err := store.FindOrCreateEntry("network", "", "platform.openai.com:443")
	if err != nil {
		t.Fatalf("FindOrCreateEntry() error: %v", err)
	}
	if _, err := store.AddRule("network", entry.ID, watchlist.Rule{
		Executable: "/usr/bin/curl",
		Decision:   "deny",
	}); err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}

	loader := &fakeLoader{}
	resolver := &countingNetIPResolver{
		records: map[string][]netip.Addr{"platform.openai.com": {netip.MustParseAddr("104.18.33.45")}},
	}
	d := &Daemon{
		store:       store,
		loader:      loader,
		dnsResolver: resolver,
	}

	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("applyWatchlist() error: %v", err)
	}

	if resolver.LookupCount("platform.openai.com") != 2 {
		t.Fatalf("applyWatchlist() performed %d DNS lookups, want 2", resolver.LookupCount("platform.openai.com"))
	}
	if len(loader.networkWatchlist) != 1 {
		t.Fatalf("expected 1 concrete network watchlist entry after synchronous refresh, got %d", len(loader.networkWatchlist))
	}
}

func TestApplyWatchlistDoesNotPromoteExecutableScopedNetworkRulesToGlobalWatch(t *testing.T) {
	dir := t.TempDir()
	executablePath := filepath.Join(dir, "curl")
	if err := os.WriteFile(executablePath, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatalf("WriteFile(executable): %v", err)
	}

	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	if err := store.Save(watchlist.Watchlist{}); err != nil {
		t.Fatalf("Save(empty) error: %v", err)
	}
	entry, err := store.AddEntry("executables", watchlist.WatchlistEntry{Path: executablePath})
	if err != nil {
		t.Fatalf("AddEntry() error: %v", err)
	}
	if _, err := store.AddRule("executables", entry.ID, watchlist.Rule{
		Resource: "github.com:443",
		Type:     "network",
		Decision: "deny",
	}); err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}

	loader := &fakeLoader{}
	d := &Daemon{
		store:       store,
		loader:      loader,
		dnsResolver: fakeNetIPResolver{records: map[string][]netip.Addr{"github.com": {netip.MustParseAddr("140.82.113.3")}}},
	}

	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("applyWatchlist() error: %v", err)
	}

	if ports := d.networkWatchHosts["github.com"]; len(ports) != 0 {
		t.Fatalf("expected no global watch ports for github.com, got %v", ports)
	}
	if len(loader.hostnamePolicyTemplates) != 1 {
		t.Fatalf("expected 1 executable hostname policy template, got %d", len(loader.hostnamePolicyTemplates))
	}
}

func TestApplyWatchlistProgramsHostnamePolicyTemplateForExactExecutableRule(t *testing.T) {
	dir := t.TempDir()
	executablePath := filepath.Join(dir, "curl")
	if err := os.WriteFile(executablePath, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatalf("WriteFile(executable): %v", err)
	}

	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	if err := store.Save(watchlist.Watchlist{
		Network: []watchlist.WatchlistEntry{{Destination: "github.com:443"}},
	}); err != nil {
		t.Fatalf("Save() error: %v", err)
	}
	entry, _, err := store.FindOrCreateEntry("network", "", "github.com:443")
	if err != nil {
		t.Fatalf("FindOrCreateEntry() error: %v", err)
	}
	if _, err := store.AddRule("network", entry.ID, watchlist.Rule{
		Executable: executablePath,
		Decision:   "deny",
	}); err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}

	expectedDev := executableKernelDeviceForTest(t, executablePath)

	stat, err := os.Stat(executablePath)
	if err != nil {
		t.Fatalf("Stat(executable): %v", err)
	}
	sys, ok := stat.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("expected Stat_t for executable, got %T", stat.Sys())
	}

	loader := &fakeLoader{}
	d := &Daemon{
		store:       store,
		loader:      loader,
		dnsResolver: fakeNetIPResolver{records: map[string][]netip.Addr{"github.com": {netip.MustParseAddr("140.82.113.3")}}},
	}

	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("applyWatchlist() error: %v", err)
	}

	field := reflect.ValueOf(loader).Elem().FieldByName("hostnamePolicyTemplates")
	if !field.IsValid() {
		t.Fatal("expected fakeLoader to expose hostnamePolicyTemplates")
	}
	if field.Len() != 1 {
		t.Fatalf("expected 1 hostname policy template, got %d", field.Len())
	}
	entryValue := field.Index(0)
	host := entryValue.FieldByName("host")
	port := entryValue.FieldByName("port")
	dev := entryValue.FieldByName("dev")
	inode := entryValue.FieldByName("inode")
	decision := entryValue.FieldByName("decision")
	if !host.IsValid() || !port.IsValid() || !dev.IsValid() || !inode.IsValid() || !decision.IsValid() {
		t.Fatal("expected hostname policy template to expose host, port, dev, inode, and decision")
	}
	if host.String() != "github.com" || uint16(port.Uint()) != 443 {
		t.Fatalf("unexpected hostname policy template target: host=%q port=%d", host.String(), uint16(port.Uint()))
	}
	if uint32(dev.Uint()) != expectedDev {
		t.Fatalf("template dev = %d, want %d", uint32(dev.Uint()), expectedDev)
	}
	if inode.Uint() != sys.Ino {
		t.Fatalf("template inode = %d, want %d", inode.Uint(), sys.Ino)
	}
	if uint8(decision.Uint()) != bpf.DecisionDeny {
		t.Fatalf("template decision = %d, want %d", uint8(decision.Uint()), bpf.DecisionDeny)
	}
}

func TestApplyWatchlistProgramsExecutableHostnamePortPoliciesForExactExecutableRule(t *testing.T) {
	dir := t.TempDir()
	executablePath := filepath.Join(dir, "curl")
	if err := os.WriteFile(executablePath, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatalf("WriteFile(executable): %v", err)
	}

	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	entry, _, err := store.FindOrCreateEntry("network", "", "github.com:443")
	if err != nil {
		t.Fatalf("FindOrCreateEntry() error: %v", err)
	}
	if _, err := store.AddRule("network", entry.ID, watchlist.Rule{
		Executable: executablePath,
		Decision:   "deny",
	}); err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}

	expectedDev := executableKernelDeviceForTest(t, executablePath)
	stat, err := os.Stat(executablePath)
	if err != nil {
		t.Fatalf("Stat(executable): %v", err)
	}
	sys, ok := stat.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("expected Stat_t for executable, got %T", stat.Sys())
	}

	loader := &fakeLoader{}
	d := &Daemon{
		store:       store,
		loader:      loader,
		dnsResolver: fakeNetIPResolver{records: map[string][]netip.Addr{"github.com": {netip.MustParseAddr("140.82.113.3")}}},
	}

	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("applyWatchlist() error: %v", err)
	}

	if len(loader.hostnamePortPolicies) != 1 {
		t.Fatalf("expected 1 executable hostname port policy template, got %d", len(loader.hostnamePortPolicies))
	}
	got := loader.hostnamePortPolicies[0]
	if got.dev != expectedDev || got.inode != sys.Ino || got.host != "github.com" {
		t.Fatalf("unexpected executable hostname port policy template: %+v", got)
	}
	if len(got.entries) != 1 || got.entries[0].Port != 443 || got.entries[0].Decision != bpf.DecisionDeny {
		t.Fatalf("unexpected executable hostname port policy entries: %+v", got.entries)
	}
}

func TestRefreshResolvedNetworkStateProgramsExecutableNetworkPolicyForExactExecutableRule(t *testing.T) {
	dir := t.TempDir()
	executablePath := filepath.Join(dir, "brave")
	if err := os.WriteFile(executablePath, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatalf("WriteFile(executable): %v", err)
	}

	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	entry, _, err := store.FindOrCreateEntry("network", "", "github.com:443")
	if err != nil {
		t.Fatalf("FindOrCreateEntry() error: %v", err)
	}
	if _, err := store.AddRule("network", entry.ID, watchlist.Rule{
		Executable: executablePath,
		Decision:   "deny",
	}); err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}

	expectedDev := executableKernelDeviceForTest(t, executablePath)

	stat, err := os.Stat(executablePath)
	if err != nil {
		t.Fatalf("Stat(executable): %v", err)
	}
	sys, ok := stat.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("expected Stat_t for executable, got %T", stat.Sys())
	}

	loader := &fakeLoader{}
	d := &Daemon{
		store:       store,
		loader:      loader,
		dnsResolver: fakeNetIPResolver{records: map[string][]netip.Addr{"github.com": {netip.MustParseAddr("140.82.114.4")}}},
	}

	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("applyWatchlist() error: %v", err)
	}
	if err := d.refreshResolvedNetworkState(time.Unix(1710000001, 0).UTC()); err != nil {
		t.Fatalf("refreshResolvedNetworkState() error: %v", err)
	}

	if len(loader.executableNetPolicies) != 1 {
		t.Fatalf("expected 1 executable network policy, got %d", len(loader.executableNetPolicies))
	}
	got := loader.executableNetPolicies[0]
	if got.dev != expectedDev || got.inode != sys.Ino {
		t.Fatalf("unexpected executable identity in policy: %+v", got)
	}
	if got.family != 2 || got.ip != "140.82.114.4" || got.port != 443 {
		t.Fatalf("unexpected executable network target: %+v", got)
	}
	if got.decision != bpf.DecisionDeny {
		t.Fatalf("policy decision = %d, want %d", got.decision, bpf.DecisionDeny)
	}
}

func TestRefreshResolvedNetworkStateProgramsWildcardPortPolicyForHostOnlyExecutableRule(t *testing.T) {
	dir := t.TempDir()
	executablePath := filepath.Join(dir, "curl")
	if err := os.WriteFile(executablePath, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatalf("WriteFile(executable): %v", err)
	}

	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	entry, err := store.AddEntry("executables", watchlist.WatchlistEntry{Path: executablePath})
	if err != nil {
		t.Fatalf("AddEntry() error: %v", err)
	}
	if _, err := store.AddRule("executables", entry.ID, watchlist.Rule{
		Resource: "github.com",
		Type:     "network",
		Decision: "deny",
	}); err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}

	expectedDev := executableKernelDeviceForTest(t, executablePath)
	stat, err := os.Stat(executablePath)
	if err != nil {
		t.Fatalf("Stat(executable): %v", err)
	}
	sys, ok := stat.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("expected Stat_t for executable, got %T", stat.Sys())
	}

	loader := &fakeLoader{}
	d := &Daemon{
		store:       store,
		loader:      loader,
		dnsResolver: fakeNetIPResolver{records: map[string][]netip.Addr{"github.com": {netip.MustParseAddr("140.82.114.4")}}},
	}

	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("applyWatchlist() error: %v", err)
	}
	if err := d.refreshResolvedNetworkState(time.Unix(1710000001, 0).UTC()); err != nil {
		t.Fatalf("refreshResolvedNetworkState() error: %v", err)
	}

	if len(loader.executableNetPolicies) != 1 {
		t.Fatalf("expected 1 executable network policy, got %d", len(loader.executableNetPolicies))
	}
	got := loader.executableNetPolicies[0]
	if got.dev != expectedDev || got.inode != sys.Ino {
		t.Fatalf("unexpected executable identity in policy: %+v", got)
	}
	if got.family != 2 || got.ip != "140.82.114.4" || got.port != 0 {
		t.Fatalf("unexpected executable network target: %+v", got)
	}
	if got.decision != bpf.DecisionDeny {
		t.Fatalf("policy decision = %d, want %d", got.decision, bpf.DecisionDeny)
	}
}

func TestRefreshResolvedNetworkStateProgramsWildcardAddressPolicyForExecutableRule(t *testing.T) {
	dir := t.TempDir()
	executablePath := filepath.Join(dir, "curl")
	if err := os.WriteFile(executablePath, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatalf("WriteFile(executable): %v", err)
	}

	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	entry, err := store.AddEntry("executables", watchlist.WatchlistEntry{Path: executablePath})
	if err != nil {
		t.Fatalf("AddEntry() error: %v", err)
	}
	if _, err := store.AddRule("executables", entry.ID, watchlist.Rule{
		Resource: "*",
		Type:     "network",
		Decision: "deny",
	}); err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}

	expectedDev := executableKernelDeviceForTest(t, executablePath)
	stat, err := os.Stat(executablePath)
	if err != nil {
		t.Fatalf("Stat(executable): %v", err)
	}
	sys, ok := stat.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("expected Stat_t for executable, got %T", stat.Sys())
	}

	loader := &fakeLoader{}
	d := &Daemon{
		store:  store,
		loader: loader,
	}

	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("applyWatchlist() error: %v", err)
	}
	if err := d.refreshResolvedNetworkState(time.Unix(1710000001, 0).UTC()); err != nil {
		t.Fatalf("refreshResolvedNetworkState() error: %v", err)
	}

	if len(loader.networkWatchlist) != 0 {
		t.Fatalf("expected 0 global network watch entries, got %d", len(loader.networkWatchlist))
	}
	if len(loader.executableNetPolicies) != 2 {
		t.Fatalf("expected 2 executable network policies, got %d", len(loader.executableNetPolicies))
	}

	gotByFamily := make(map[uint16]fakeExecutableNetworkPolicy, len(loader.executableNetPolicies))
	for _, got := range loader.executableNetPolicies {
		gotByFamily[got.family] = got
	}

	for _, family := range []uint16{2, 10} {
		got, ok := gotByFamily[family]
		if !ok {
			t.Fatalf("missing executable network policy for family %d", family)
		}
		if got.dev != expectedDev || got.inode != sys.Ino {
			t.Fatalf("unexpected executable identity in policy: %+v", got)
		}
		if got.ip != "" || got.port != 0 {
			t.Fatalf("unexpected wildcard executable network target: %+v", got)
		}
		if got.decision != bpf.DecisionDeny {
			t.Fatalf("policy decision = %d, want %d", got.decision, bpf.DecisionDeny)
		}
	}
}

func TestRefreshResolvedNetworkStateUpdatesExecutableNetworkPoliciesWithFreshDNS(t *testing.T) {
	dir := t.TempDir()
	executablePath := filepath.Join(dir, "brave")
	if err := os.WriteFile(executablePath, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatalf("WriteFile(executable): %v", err)
	}

	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	entry, _, err := store.FindOrCreateEntry("network", "", "github.com:443")
	if err != nil {
		t.Fatalf("FindOrCreateEntry() error: %v", err)
	}
	if _, err := store.AddRule("network", entry.ID, watchlist.Rule{
		Executable: executablePath,
		Decision:   "deny",
	}); err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}

	type rotatingResolver struct {
		mu    sync.Mutex
		calls int
	}
	var resolver rotatingResolver
	d := &Daemon{
		store:  store,
		loader: &fakeLoader{},
		dnsResolver: fakeNetIPResolverFunc(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			resolver.mu.Lock()
			resolver.calls++
			call := resolver.calls
			resolver.mu.Unlock()
			if call == 1 {
				return []netip.Addr{netip.MustParseAddr("140.82.113.4")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("140.82.114.4")}, nil
		}),
		hostnameLookups: newHostnameLookupCache(5 * time.Minute),
	}

	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("first applyWatchlist() error: %v", err)
	}
	if err := d.refreshResolvedNetworkState(time.Unix(1710000001, 0).UTC()); err != nil {
		t.Fatalf("first refreshResolvedNetworkState() error: %v", err)
	}
	if err := d.refreshResolvedNetworkState(time.Unix(1710000002, 0).UTC()); err != nil {
		t.Fatalf("second refreshResolvedNetworkState() error: %v", err)
	}

	if len(d.executableNetCache) == 0 {
		t.Fatal("expected executable network policies after refresh")
	}
	found := false
	for key := range d.executableNetCache {
		if key.ip == "140.82.114.4" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected refreshed executable network policies to include 140.82.114.4")
	}
}

func TestRefreshResolvedNetworkStateDedupesHostnameLookups(t *testing.T) {
	dir := t.TempDir()
	executablePathA := filepath.Join(dir, "curl-a")
	executablePathB := filepath.Join(dir, "curl-b")
	for _, path := range []string{executablePathA, executablePathB} {
		if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
			t.Fatalf("WriteFile(%s): %v", path, err)
		}
	}

	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	entry, _, err := store.FindOrCreateEntry("network", "", "github.com:443")
	if err != nil {
		t.Fatalf("FindOrCreateEntry() error: %v", err)
	}
	for _, executable := range []string{executablePathA, executablePathB} {
		if _, err := store.AddRule("network", entry.ID, watchlist.Rule{
			Executable: executable,
			Decision:   "deny",
		}); err != nil {
			t.Fatalf("AddRule(%s) error: %v", executable, err)
		}
	}

	loader := &fakeLoader{}
	resolver := &countingNetIPResolver{
		records: map[string][]netip.Addr{"github.com": {netip.MustParseAddr("140.82.114.4")}},
	}
	d := &Daemon{
		store:           store,
		loader:          loader,
		dnsResolver:     resolver,
		hostnameLookups: newHostnameLookupCache(5 * time.Minute),
	}

	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("applyWatchlist() error: %v", err)
	}
	if err := d.refreshResolvedNetworkState(time.Unix(1710000001, 0).UTC()); err != nil {
		t.Fatalf("refreshResolvedNetworkState() error: %v", err)
	}

	if resolver.LookupCount("github.com") != 4 {
		t.Fatalf("LookupNetIP(github.com) called %d times, want 4", resolver.LookupCount("github.com"))
	}
	if len(loader.networkWatchlist) != 1 {
		t.Fatalf("expected 1 network watch entry, got %d", len(loader.networkWatchlist))
	}
	if len(loader.executableNetPolicies) != 2 {
		t.Fatalf("expected 2 executable network policies, got %d", len(loader.executableNetPolicies))
	}
}

func TestApplyWatchlistSynchronouslySeedsResolvedNetworkPolicies(t *testing.T) {
	dir := t.TempDir()
	executablePath := filepath.Join(dir, "curl")
	if err := os.WriteFile(executablePath, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatalf("WriteFile(%s): %v", executablePath, err)
	}

	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	entry, _, err := store.FindOrCreateEntry("network", "", "github.com:443")
	if err != nil {
		t.Fatalf("FindOrCreateEntry() error: %v", err)
	}
	if _, err := store.AddRule("network", entry.ID, watchlist.Rule{
		Executable: executablePath,
		Decision:   "deny",
	}); err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}

	loader := &fakeLoader{}
	resolver := &countingNetIPResolver{
		records: map[string][]netip.Addr{"github.com": {netip.MustParseAddr("140.82.114.4")}},
	}
	d := &Daemon{
		store:                    store,
		loader:                   loader,
		dnsResolver:              resolver,
		hostnameLookups:          newHostnameLookupCache(5 * time.Minute),
		networkWatchCache:   make(map[networkWatchCacheKey]struct{}),
		networkWatchHosts:   make(map[string]map[uint16]struct{}),
		hostnamePolicyCache: make(map[hostnamePolicyTemplateCacheKey]uint8),
		executableNetCache:  make(map[executableNetworkPolicyCacheKey]uint8),
	}

	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("applyWatchlist() error: %v", err)
	}

	if resolver.LookupCount("github.com") != 2 {
		t.Fatalf("LookupNetIP(github.com) called %d times, want 2 before applyWatchlist returns", resolver.LookupCount("github.com"))
	}
	if len(loader.networkWatchlist) != 1 {
		t.Fatalf("expected 1 resolved network watch entry before applyWatchlist returns, got %d", len(loader.networkWatchlist))
	}
	if len(loader.executableNetPolicies) != 1 {
		t.Fatalf("expected 1 resolved executable network policy before applyWatchlist returns, got %d", len(loader.executableNetPolicies))
	}
}

func TestApplyWatchlistSynchronouslyUnionsRotatingDNSResponses(t *testing.T) {
	dir := t.TempDir()
	executablePath := filepath.Join(dir, "curl")
	if err := os.WriteFile(executablePath, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatalf("WriteFile(%s): %v", executablePath, err)
	}

	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	if err := store.Save(watchlist.Watchlist{
		Network: []watchlist.WatchlistEntry{{
			Destination: "github.com:443",
			Rules: []watchlist.Rule{{
				Executable: executablePath,
				Decision:   "deny",
			}},
		}},
	}); err != nil {
		t.Fatalf("Save() error: %v", err)
	}

	type rotatingResolver struct{ calls int }
	var resolver rotatingResolver
	d := &Daemon{
		store:  store,
		loader: &fakeLoader{},
		dnsResolver: fakeNetIPResolverFunc(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			resolver.calls++
			switch resolver.calls {
			case 1:
				return []netip.Addr{netip.MustParseAddr("140.82.112.3")}, nil
			case 2:
				return []netip.Addr{netip.MustParseAddr("140.82.112.4")}, nil
			case 3:
				return []netip.Addr{netip.MustParseAddr("140.82.113.4")}, nil
			case 4:
				return []netip.Addr{netip.MustParseAddr("140.82.114.4")}, nil
			default:
				return []netip.Addr{netip.MustParseAddr("140.82.114.4")}, nil
			}
		}),
		hostnameLookups:          newHostnameLookupCache(5 * time.Minute),
		networkWatchCache:       make(map[networkWatchCacheKey]struct{}),
		networkWatchHosts:       make(map[string]map[uint16]struct{}),
		hostnamePolicyCache:     make(map[hostnamePolicyTemplateCacheKey]uint8),
		hostnamePortPolicyCache: make(map[hostnamePolicyPortsCacheKey][]bpf.HostPortDecision),
		executableNetCache:      make(map[executableNetworkPolicyCacheKey]uint8),
	}

	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("applyWatchlist() error: %v", err)
	}

	if resolver.calls != 4 {
		t.Fatalf("LookupNetIP(github.com) called %d times, want 4 to union rotating answers", resolver.calls)
	}
	if len(d.executableNetCache) != 4 {
		t.Fatalf("expected 4 executable network policies after unioning rotating DNS answers, got %d", len(d.executableNetCache))
	}
}

func TestApplyWatchlistSynchronouslyUsesSeedResolversToUnionAdditionalDNSAnswers(t *testing.T) {
	dir := t.TempDir()
	executablePath := filepath.Join(dir, "curl")
	if err := os.WriteFile(executablePath, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatalf("WriteFile(%s): %v", executablePath, err)
	}

	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	if err := store.Save(watchlist.Watchlist{
		Network: []watchlist.WatchlistEntry{{
			Destination: "github.com:443",
			Rules: []watchlist.Rule{{
				Executable: executablePath,
				Decision:   "deny",
			}},
		}},
	}); err != nil {
		t.Fatalf("Save() error: %v", err)
	}

	systemResolver := fakeNetIPResolver{records: map[string][]netip.Addr{
		"github.com": {netip.MustParseAddr("140.82.114.4")},
	}}
	trustedResolver := fakeNetIPResolver{records: map[string][]netip.Addr{
		"github.com": {
			netip.MustParseAddr("140.82.112.4"),
			netip.MustParseAddr("140.82.112.3"),
			netip.MustParseAddr("140.82.113.4"),
		},
	}}

	d := &Daemon{
		store:         store,
		loader:        &fakeLoader{},
		dnsResolver:   systemResolver,
		seedResolvers: []taint.NetIPResolver{systemResolver, trustedResolver},
		hostnameLookups:          newHostnameLookupCache(5 * time.Minute),
		networkWatchCache:       make(map[networkWatchCacheKey]struct{}),
		networkWatchHosts:       make(map[string]map[uint16]struct{}),
		hostnamePolicyCache:     make(map[hostnamePolicyTemplateCacheKey]uint8),
		hostnamePortPolicyCache: make(map[hostnamePolicyPortsCacheKey][]bpf.HostPortDecision),
		executableNetCache:      make(map[executableNetworkPolicyCacheKey]uint8),
	}

	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("applyWatchlist() error: %v", err)
	}

	if len(d.executableNetCache) != 4 {
		t.Fatalf("expected 4 executable network policies after unioning system and trusted seed resolvers, got %d", len(d.executableNetCache))
	}
}

func TestRefreshResolvedNetworkStateResyncsPromptedProcessAfterNetworkRuleChange(t *testing.T) {
	dir := t.TempDir()
	executablePath, err := os.Executable()
	if err != nil {
		t.Fatalf("Executable() error: %v", err)
	}

	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	entry, _, err := store.FindOrCreateEntry("network", "", "github.com:443")
	if err != nil {
		t.Fatalf("FindOrCreateEntry() error: %v", err)
	}
	if _, err := store.AddRule("network", entry.ID, watchlist.Rule{
		Executable: executablePath,
		Decision:   "deny",
	}); err != nil {
		t.Fatalf("AddRule(deny) error: %v", err)
	}

	loader := &fakeLoader{}
	d := &Daemon{
		store:                    store,
		loader:                   loader,
		dnsResolver:              fakeNetIPResolver{records: map[string][]netip.Addr{"github.com": {netip.MustParseAddr("140.82.113.4")}}},
		hostnameLookups:          newHostnameLookupCache(5 * time.Minute),
		networkWatchCache:   make(map[networkWatchCacheKey]struct{}),
		networkWatchHosts:   make(map[string]map[uint16]struct{}),
		hostnamePolicyCache: make(map[hostnamePolicyTemplateCacheKey]uint8),
		executableNetCache:  make(map[executableNetworkPolicyCacheKey]uint8),
	}

	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("initial applyWatchlist() error: %v", err)
	}
	if err := d.refreshResolvedNetworkState(time.Unix(1710000001, 0).UTC()); err != nil {
		t.Fatalf("initial refreshResolvedNetworkState() error: %v", err)
	}

	if _, err := store.AddRule("network", entry.ID, watchlist.Rule{
		Executable: executablePath,
		Decision:   "allow",
	}); err != nil {
		t.Fatalf("AddRule(allow) error: %v", err)
	}
	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("allow applyWatchlist() error: %v", err)
	}
	if err := d.refreshResolvedNetworkState(time.Unix(1710000002, 0).UTC()); err != nil {
		t.Fatalf("allow refreshResolvedNetworkState() error: %v", err)
	}

	pid := uint32(os.Getpid())
	d.applyRule(watchlist.Rule{
		Executable: executablePath,
		Decision:   "allow",
	}, events.Event{
		Type:            events.NetworkConnect,
		PID:             pid,
		TGID:            pid,
		Executable:      executablePath,
		DestinationHost: "github.com",
		DestinationIP:   "140.82.113.4",
		DestinationPort: 443,
	})

	if len(loader.networkPolicies) == 0 {
		t.Fatal("expected prompt allow to preload a per-PID network policy")
	}
	last := loader.networkPolicies[len(loader.networkPolicies)-1]
	if last.tgid != pid || last.ip != "140.82.113.4" || last.port != 443 || last.decision != bpf.DecisionAllow {
		t.Fatalf("unexpected prompt allow policy: %+v", last)
	}

	beforeResync := len(loader.networkPolicies)
	if _, err := store.AddRule("network", entry.ID, watchlist.Rule{
		Executable: executablePath,
		Decision:   "deny",
	}); err != nil {
		t.Fatalf("AddRule(revert deny) error: %v", err)
	}
	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("deny applyWatchlist() error: %v", err)
	}
	if err := d.refreshResolvedNetworkState(time.Unix(1710000003, 0).UTC()); err != nil {
		t.Fatalf("deny refreshResolvedNetworkState() error: %v", err)
	}

	if len(loader.removedNetworks) == 0 || loader.removedNetworks[len(loader.removedNetworks)-1] != pid {
		t.Fatalf("removedNetworks = %v, want trailing pid %d", loader.removedNetworks, pid)
	}
	if len(loader.networkPolicies) <= beforeResync {
		t.Fatalf("expected resync to add a fresh deny policy, still have %d policy calls", len(loader.networkPolicies))
	}

	foundDeny := false
	for _, policy := range loader.networkPolicies[beforeResync:] {
		if policy.tgid == pid && policy.ip == "140.82.113.4" && policy.port == 443 && policy.decision == bpf.DecisionDeny {
			foundDeny = true
			break
		}
	}
	if !foundDeny {
		t.Fatalf("network policies after resync = %+v, want deny for pid %d", loader.networkPolicies[beforeResync:], pid)
	}
}

func TestRefreshResolvedNetworkLoopRunsInitialRefreshImmediately(t *testing.T) {
	dir := t.TempDir()
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	entry, _, err := store.FindOrCreateEntry("network", "", "github.com:443")
	if err != nil {
		t.Fatalf("FindOrCreateEntry() error: %v", err)
	}
	if _, err := store.AddRule("network", entry.ID, watchlist.Rule{
		Executable: "/opt/brave-bin/brave",
		Decision:   "deny",
	}); err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}

	loader := &fakeLoader{}
	resolver := &countingNetIPResolver{
		records: map[string][]netip.Addr{"github.com": {netip.MustParseAddr("140.82.114.4")}},
	}
	d := &Daemon{
		store:                          store,
		loader:                         loader,
		dnsResolver:                    resolver,
		hostnameLookups:                newHostnameLookupCache(5 * time.Minute),
		resolvedNetworkRefreshInterval: 0,
	}

	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("applyWatchlist() error: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		d.refreshResolvedNetworkLoop(ctx)
		close(done)
	}()

	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) {
		if resolver.LookupCount("github.com") > 0 {
			cancel()
			<-done
			return
		}
		time.Sleep(5 * time.Millisecond)
	}

	cancel()
	<-done
	t.Fatal("expected refreshResolvedNetworkLoop() to perform an initial refresh immediately")
}

func executableKernelDeviceForTest(t *testing.T, path string) uint32 {
	t.Helper()

	manager := watchlist.NewManager(userctx.RealHomeDir())
	entries, err := manager.ResolveGlobs([]string{path})
	if err != nil {
		t.Fatalf("ResolveGlobs(%s) error: %v", path, err)
	}
	if len(entries) != 1 {
		t.Fatalf("ResolveGlobs(%s) returned %d entries, want 1", path, len(entries))
	}
	return entries[0].Dev
}

func TestExecutableIdentityUsesKernelMountDevice(t *testing.T) {
	const path = "/usr/bin/curl"

	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			t.Skipf("%s not present", path)
		}
		t.Fatalf("Stat(%s) error: %v", path, err)
	}
	sys, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("expected Stat_t for %s, got %T", path, info.Sys())
	}

	expectedDev := executableKernelDeviceForTest(t, path)
	if expectedDev == uint32(sys.Dev) {
		t.Skipf("%s does not reproduce stat.Dev/kernelDev mismatch on this machine", path)
	}

	gotDev, gotInode, ok := executableIdentity(path)
	if !ok {
		t.Fatalf("executableIdentity(%s) reported missing identity", path)
	}
	if gotDev != expectedDev {
		t.Fatalf("dev = %d, want %d", gotDev, expectedDev)
	}
	if gotInode != sys.Ino {
		t.Fatalf("inode = %d, want %d", gotInode, sys.Ino)
	}
}

func TestObserveHostnameLookupExtendsWatchedHostIPs(t *testing.T) {
	loader := &fakeLoader{}
	d := &Daemon{
		loader:            loader,
		networkWatchCache: make(map[networkWatchCacheKey]struct{}),
		dnsResolver: fakeNetIPResolver{records: map[string][]netip.Addr{
			"github.com": {netip.MustParseAddr("140.82.113.3")},
		}},
	}
	d.networkWatchHosts = map[string]map[uint16]struct{}{
		"github.com": {443: {}},
	}

	when := time.Unix(1710000000, 0).UTC()
	d.observeHostnameLookup(700, "github.com", []netip.Addr{netip.MustParseAddr("140.82.113.3")}, when)

	if len(loader.networkWatchlist) != 1 {
		t.Fatalf("expected 1 dynamically learned network watch entry, got %d", len(loader.networkWatchlist))
	}
	got := loader.networkWatchlist[0]
	if got.ip != "140.82.113.3" || got.port != 443 || got.family != 2 {
		t.Fatalf("unexpected dynamically watched network entry: %+v", got)
	}

	cache := d.snapshotNetworkWatchCache()
	key := networkWatchCacheKey{family: 2, ip: "140.82.113.3", port: 443}
	if _, ok := cache[key]; !ok {
		t.Fatalf("expected dynamically learned watch key %+v in cache", key)
	}
}

func TestResolveFileAccessDecisionAppliesStoredPolicy(t *testing.T) {
	dir := t.TempDir()
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	entry, _, err := store.FindOrCreateEntry("files", "/etc/shadow", "")
	if err != nil {
		t.Fatalf("FindOrCreateEntry() error: %v", err)
	}
	if _, err := store.AddRule("files", entry.ID, watchlist.Rule{
		Executable: "/usr/bin/cat",
		Decision:   "deny",
	}); err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}

	loader := &fakeLoader{}
	d := &Daemon{
		store:  store,
		loader: loader,
	}

	event := events.Event{
		PID:        101,
		TGID:       202,
		Dev:        11,
		Inode:      22,
		Executable: "/usr/bin/cat",
		FilePath:   "/etc/shadow",
		Decision:   "pending",
	}

	got := d.resolveFileAccessDecision(event)
	if got.Decision != "denied" {
		t.Fatalf("Decision = %q, want %q", got.Decision, "denied")
	}
	if len(loader.filePolicies) != 1 {
		t.Fatalf("SetPolicy() calls = %d, want 1", len(loader.filePolicies))
	}
	if loader.filePolicies[0].decision != bpf.DecisionDeny {
		t.Fatalf("SetPolicy() decision = %d, want %d", loader.filePolicies[0].decision, bpf.DecisionDeny)
	}
}

func TestApplyWatchlistReloadsSensitiveInodes(t *testing.T) {
	dir := t.TempDir()

	firstPath := filepath.Join(dir, "first.secret")
	secondPath := filepath.Join(dir, "second.secret")
	if err := os.WriteFile(firstPath, []byte("one"), 0600); err != nil {
		t.Fatalf("WriteFile(firstPath) error: %v", err)
	}
	if err := os.WriteFile(secondPath, []byte("two"), 0600); err != nil {
		t.Fatalf("WriteFile(secondPath) error: %v", err)
	}

	loader := &fakeLoader{}
	d := &Daemon{
		watcher:    watchlist.NewManager(""),
		loader:     loader,
		inodeCache: make(map[inodeCacheKey]string),
	}

	if err := d.applyWatchlist(watchlist.Watchlist{Files: []watchlist.WatchlistEntry{{Path: firstPath}}}); err != nil {
		t.Fatalf("applyWatchlist(first) error: %v", err)
	}

	firstEntries, err := d.watcher.ResolveGlobs([]string{firstPath})
	if err != nil {
		t.Fatalf("ResolveGlobs(first) error: %v", err)
	}
	secondEntries, err := d.watcher.ResolveGlobs([]string{secondPath})
	if err != nil {
		t.Fatalf("ResolveGlobs(second) error: %v", err)
	}
	if len(firstEntries) != 1 || len(secondEntries) != 1 {
		t.Fatalf("expected 1 entry for each file, got %d and %d", len(firstEntries), len(secondEntries))
	}

	if got := d.resolveInodePath(firstEntries[0].Dev, firstEntries[0].Inode); got != firstPath {
		t.Fatalf("resolveInodePath(first) = %q, want %q", got, firstPath)
	}

	if err := d.applyWatchlist(watchlist.Watchlist{Files: []watchlist.WatchlistEntry{{Path: secondPath}}}); err != nil {
		t.Fatalf("applyWatchlist(second) error: %v", err)
	}

	if len(loader.added) != 2 {
		t.Fatalf("added count = %d, want 2", len(loader.added))
	}
	if len(loader.removed) != 1 {
		t.Fatalf("removed count = %d, want 1", len(loader.removed))
	}
	if loader.removed[0] != newInodeCacheKey(firstEntries[0].Dev, firstEntries[0].Inode) {
		t.Fatalf("removed key = %+v, want %+v", loader.removed[0], newInodeCacheKey(firstEntries[0].Dev, firstEntries[0].Inode))
	}
	if got := d.resolveInodePath(secondEntries[0].Dev, secondEntries[0].Inode); got != secondPath {
		t.Fatalf("resolveInodePath(second) = %q, want %q", got, secondPath)
	}

	missing := d.resolveInodePath(firstEntries[0].Dev, firstEntries[0].Inode)
	if !strings.HasPrefix(missing, "inode:") {
		t.Fatalf("old inode should no longer resolve to a path, got %q", missing)
	}
}

func TestApplyWatchlistIncludesExecutableFileRuleResources(t *testing.T) {
	dir := t.TempDir()

	resourcePath := filepath.Join(dir, "watched.txt")
	if err := os.WriteFile(resourcePath, []byte("secret"), 0600); err != nil {
		t.Fatalf("WriteFile(resourcePath) error: %v", err)
	}

	loader := &fakeLoader{}
	d := &Daemon{
		watcher:    watchlist.NewManager(""),
		loader:     loader,
		inodeCache: make(map[inodeCacheKey]string),
	}

	wl := watchlist.Watchlist{
		Executables: []watchlist.WatchlistEntry{
			{
				Path: "/usr/bin/cat",
				Rules: []watchlist.Rule{
					{
						Resource: resourcePath,
						Type:     "file",
						Decision: "deny",
					},
				},
			},
		},
	}

	if err := d.applyWatchlist(wl); err != nil {
		t.Fatalf("applyWatchlist() error: %v", err)
	}

	entries, err := d.watcher.ResolveGlobs([]string{resourcePath})
	if err != nil {
		t.Fatalf("ResolveGlobs(resourcePath) error: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 inode entry for watched resource, got %d", len(entries))
	}

	if got := d.resolveInodePath(entries[0].Dev, entries[0].Inode); got != resourcePath {
		t.Fatalf("resolveInodePath() = %q, want %q", got, resourcePath)
	}
	if len(loader.added) != 1 {
		t.Fatalf("added count = %d, want 1", len(loader.added))
	}
}

func TestPrepopulateFilePoliciesForExecutableIncludesExecutableFileRules(t *testing.T) {
	dir := t.TempDir()

	resourcePath := filepath.Join(dir, "watched.txt")
	if err := os.WriteFile(resourcePath, []byte("secret"), 0600); err != nil {
		t.Fatalf("WriteFile(resourcePath) error: %v", err)
	}

	entries, err := watchlist.NewManager("").ResolveGlobs([]string{resourcePath})
	if err != nil {
		t.Fatalf("ResolveGlobs(resourcePath) error: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 inode entry for watched resource, got %d", len(entries))
	}

	loader := &fakeLoader{}
	d := &Daemon{
		loader: loader,
		inodeCache: map[inodeCacheKey]string{
			newInodeCacheKey(entries[0].Dev, entries[0].Inode): resourcePath,
		},
	}

	wl := watchlist.Watchlist{
		Executables: []watchlist.WatchlistEntry{
			{
				Path: "/usr/bin/cat",
				Rules: []watchlist.Rule{
					{
						Resource: resourcePath,
						Type:     "file",
						Decision: "deny",
					},
				},
			},
		},
	}

	d.prepopulateFilePoliciesForExecutable(101, "/usr/bin/cat", wl)

	if len(loader.filePolicies) != 1 {
		t.Fatalf("SetFilePolicy() calls = %d, want 1", len(loader.filePolicies))
	}
	if loader.filePolicies[0].tgid != 101 {
		t.Fatalf("SetFilePolicy() tgid = %d, want %d", loader.filePolicies[0].tgid, 101)
	}
	if loader.filePolicies[0].dev != entries[0].Dev || loader.filePolicies[0].inode != entries[0].Inode {
		t.Fatalf("SetPolicy() target = (%d,%d), want (%d,%d)", loader.filePolicies[0].dev, loader.filePolicies[0].inode, entries[0].Dev, entries[0].Inode)
	}
	if loader.filePolicies[0].decision != bpf.DecisionDeny {
		t.Fatalf("SetPolicy() decision = %d, want %d", loader.filePolicies[0].decision, bpf.DecisionDeny)
	}
}

func TestApplyWatchlistKeepsDerivedFilesAcrossReload(t *testing.T) {
	dir := t.TempDir()

	persistedPath := filepath.Join(dir, "persisted.secret")
	updatedPath := filepath.Join(dir, "updated.secret")
	derivedPath := filepath.Join(dir, "derived.secret")
	for _, path := range []string{persistedPath, updatedPath, derivedPath} {
		if err := os.WriteFile(path, []byte(path), 0600); err != nil {
			t.Fatalf("WriteFile(%s) error: %v", path, err)
		}
	}

	loader := &fakeLoader{}
	graph := taint.NewGraph(nil)
	graphState := graph.State()
	graphState.DerivedFiles[derivedPath] = taint.DerivedFile{
		Path:         derivedPath,
		ProviderTags: []string{"aws"},
		CreatedByPID: 100,
		CreatedAt:    time.Unix(1710000000, 0).UTC(),
		TaintReason:  "created by tainted pid 100",
	}
	graph = taint.NewGraphWithState(nil, graphState)

	d := &Daemon{
		watcher:    watchlist.NewManager(""),
		loader:     loader,
		inodeCache: make(map[inodeCacheKey]string),
		taintGraph: graph,
	}

	if err := d.applyWatchlist(watchlist.Watchlist{Files: []watchlist.WatchlistEntry{{Path: persistedPath}}}); err != nil {
		t.Fatalf("applyWatchlist(first) error: %v", err)
	}
	if got := d.resolveInodePathFromPath(t, derivedPath); got != derivedPath {
		t.Fatalf("expected derived path to be watched after first load, got %q", got)
	}

	if err := d.applyWatchlist(watchlist.Watchlist{Files: []watchlist.WatchlistEntry{{Path: updatedPath}}}); err != nil {
		t.Fatalf("applyWatchlist(second) error: %v", err)
	}

	if got := d.resolveInodePathFromPath(t, derivedPath); got != derivedPath {
		t.Fatalf("expected derived path to remain watched after reload, got %q", got)
	}
	if got := d.resolveInodePathFromPath(t, updatedPath); got != updatedPath {
		t.Fatalf("expected updated persisted path to be watched after reload, got %q", got)
	}
	if len(loader.removed) != 1 {
		t.Fatalf("expected only old persisted inode to be removed, got %d removals", len(loader.removed))
	}
}

func TestRefreshWatchlistLoopReappliesChangedWatchlist(t *testing.T) {
	dir := t.TempDir()

	firstPath := filepath.Join(dir, "first.secret")
	secondPath := filepath.Join(dir, "second.secret")
	for _, path := range []string{firstPath, secondPath} {
		if err := os.WriteFile(path, []byte(path), 0600); err != nil {
			t.Fatalf("WriteFile(%s) error: %v", path, err)
		}
	}

	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	if err := store.Save(watchlist.Watchlist{Files: []watchlist.WatchlistEntry{{Path: firstPath}}}); err != nil {
		t.Fatalf("Save(first) error: %v", err)
	}

	d := &Daemon{
		configDir:                dir,
		store:                    store,
		watcher:                  watchlist.NewManager(""),
		inodeCache:               make(map[inodeCacheKey]string),
		watchlistRefreshInterval: 20 * time.Millisecond,
	}

	if err := d.loadWatchlist(); err != nil {
		t.Fatalf("loadWatchlist() error: %v", err)
	}
	if got := d.resolveInodePathFromPath(t, firstPath); got != firstPath {
		t.Fatalf("expected first path to be active before refresh, got %q", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		d.refreshWatchlistLoop(ctx)
		close(done)
	}()

	if err := store.Save(watchlist.Watchlist{Files: []watchlist.WatchlistEntry{{Path: secondPath}}}); err != nil {
		t.Fatalf("Save(second) error: %v", err)
	}

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if got := d.resolveInodePathFromPath(t, secondPath); got == secondPath {
			cancel()
			<-done

			missing := d.resolveInodePathFromPath(t, firstPath)
			if !strings.HasPrefix(missing, "inode:") {
				t.Fatalf("expected first path to be removed after refresh, got %q", missing)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	<-done
	t.Fatal("expected periodic watchlist refresh to apply updated watchlist")
}

func TestWatchWatchlistLoopReloadsDirectFileSave(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "watchlist.yaml")

	firstPath := filepath.Join(dir, "first.secret")
	secondPath := filepath.Join(dir, "second.secret")
	for _, secretPath := range []string{firstPath, secondPath} {
		if err := os.WriteFile(secretPath, []byte(secretPath), 0600); err != nil {
			t.Fatalf("WriteFile(%s) error: %v", secretPath, err)
		}
	}

	store, err := watchlist.NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	if err := store.Save(watchlist.Watchlist{Files: []watchlist.WatchlistEntry{{Path: firstPath}}}); err != nil {
		t.Fatalf("Save(first) error: %v", err)
	}

	d := &Daemon{
		configDir:  dir,
		store:      store,
		watcher:    watchlist.NewManager(""),
		inodeCache: make(map[inodeCacheKey]string),
	}

	if err := d.loadWatchlist(); err != nil {
		t.Fatalf("loadWatchlist() error: %v", err)
	}
	if got := d.resolveInodePathFromPath(t, firstPath); got != firstPath {
		t.Fatalf("expected first path to be active before file save, got %q", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		d.watchWatchlistLoop(ctx)
		close(done)
	}()
	time.Sleep(25 * time.Millisecond)

	updated := watchlist.Watchlist{Files: []watchlist.WatchlistEntry{{Path: secondPath}}}
	data, err := yaml.Marshal(&updated)
	if err != nil {
		t.Fatalf("yaml.Marshal() error: %v", err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatalf("WriteFile(watchlist.yaml) error: %v", err)
	}

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if got := d.resolveInodePathFromPath(t, secondPath); got == secondPath {
			cancel()
			<-done

			missing := d.resolveInodePathFromPath(t, firstPath)
			if !strings.HasPrefix(missing, "inode:") {
				t.Fatalf("expected first path to be removed after file save, got %q", missing)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	<-done
	t.Fatal("expected direct watchlist.yaml save to apply updated watchlist")
}

func TestLoadWatchlistReloadsExternalNetworkRuleChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "watchlist.yaml")

	store, err := watchlist.NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	if err := store.Save(watchlist.Watchlist{
		Network: []watchlist.WatchlistEntry{{Destination: "github.com:443"}},
	}); err != nil {
		t.Fatalf("Save(initial) error: %v", err)
	}

	d := &Daemon{
		configDir:                dir,
		store:                    store,
		watchlistRefreshInterval: 20 * time.Millisecond,
	}
	if err := d.loadWatchlist(); err != nil {
		t.Fatalf("loadWatchlist(initial) error: %v", err)
	}

	event := &events.Event{
		Type:            events.NetworkConnect,
		Executable:      "/opt/brave-bin/brave",
		DestinationHost: "github.com",
		DestinationIP:   "140.82.112.3",
		DestinationPort: 443,
	}
	if got := d.resolveNetworkAccessDecision(event); got != "pending" {
		t.Fatalf("resolveNetworkAccessDecision(initial) = %q, want %q", got, "pending")
	}

	external, err := watchlist.NewStore(path)
	if err != nil {
		t.Fatalf("NewStore(external) error: %v", err)
	}
	entry, _, err := external.FindOrCreateEntry("network", "", "github.com:443")
	if err != nil {
		t.Fatalf("FindOrCreateEntry() error: %v", err)
	}
	if _, err := external.AddRule("network", entry.ID, watchlist.Rule{
		Executable: "*",
		Decision:   "deny",
	}); err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}

	if err := d.loadWatchlist(); err != nil {
		t.Fatalf("loadWatchlist(reload) error: %v", err)
	}
	if got := d.resolveNetworkAccessDecision(event); got != "denied" {
		t.Fatalf("resolveNetworkAccessDecision(reload) = %q, want %q", got, "denied")
	}
}

func TestRecordFileReadTaintMarksEventAndPersistsState(t *testing.T) {
	dir := t.TempDir()
	store, err := taint.NewStore(config.TaintStatePath(dir))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	d := &Daemon{
		configDir:  dir,
		taintStore: store,
		taintGraph: taint.NewGraph(taint.DefaultClassifier{}),
	}

	event := events.Event{
		PID:        4242,
		Executable: "/usr/bin/aws",
		FilePath:   "/home/victor/.aws/credentials",
	}

	if ok := d.recordFileReadTaint(&event, time.Unix(1710000000, 0).UTC()); !ok {
		t.Fatal("expected recordFileReadTaint to taint watched file access")
	}
	if !event.Tainted {
		t.Fatal("expected event to be marked tainted")
	}
	if !containsTag(event.ProviderTags, "aws") {
		t.Fatalf("expected aws provider tag, got %v", event.ProviderTags)
	}

	loaded, err := store.Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if len(loaded.LiveProcesses) != 1 {
		t.Fatalf("expected 1 persisted live process, got %d", len(loaded.LiveProcesses))
	}
}

func TestRecordExecTaintInheritsParentTaint(t *testing.T) {
	dir := t.TempDir()
	store, err := taint.NewStore(config.TaintStatePath(dir))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	graph := taint.NewGraph(taint.DefaultClassifier{})
	if _, ok := graph.RecordFileRead(100, 1000, "victor", "login", "/usr/bin/aws", "/home/victor/.aws/credentials", time.Unix(1710000000, 0).UTC()); !ok {
		t.Fatal("expected seed file read to taint parent process")
	}

	d := &Daemon{
		configDir:  dir,
		taintStore: store,
		taintGraph: graph,
		parentPIDLookup: func(pid uint32) (uint32, error) {
			if pid != 200 {
				t.Fatalf("unexpected pid lookup: %d", pid)
			}
			return 100, nil
		},
	}

	if ok := d.recordExecTaint(200, "/usr/bin/python3", time.Unix(1710000010, 0).UTC()); !ok {
		t.Fatal("expected child exec to inherit taint")
	}

	loaded, err := store.Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	child, ok := loaded.LiveProcesses[200]
	if !ok {
		t.Fatal("expected child pid 200 to be persisted as tainted")
	}
	if !containsTag(child.ProviderTags, "aws") {
		t.Fatalf("expected child tags to contain aws, got %v", child.ProviderTags)
	}
}

func TestRecordFileReadTaintProgramsProviderNetworkPolicies(t *testing.T) {
	dir := t.TempDir()
	store, err := taint.NewStore(config.TaintStatePath(dir))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	cache := taint.NewProviderCache(fakeNetIPResolver{
		records: map[string][]netip.Addr{
			"sts.amazonaws.com": {netip.MustParseAddr("3.5.140.1")},
		},
	}, map[string][]string{
		"aws": {"sts.amazonaws.com"},
	})
	if err := cache.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh() error: %v", err)
	}

	loader := &fakeLoader{}
	d := &Daemon{
		configDir:     dir,
		taintStore:    store,
		taintGraph:    taint.NewGraph(taint.DefaultClassifier{}),
		loader:        loader,
		providerCache: cache,
	}

	event := events.Event{
		PID:        500,
		Executable: "/usr/bin/aws",
		FilePath:   "/home/victor/.aws/credentials",
	}
	if ok := d.recordFileReadTaint(&event, time.Unix(1710000000, 0).UTC()); !ok {
		t.Fatal("expected watched file read to taint pid")
	}

	if len(loader.taintedPIDs) != 1 || loader.taintedPIDs[0] != 500 {
		t.Fatalf("taintedPIDs = %v, want [500]", loader.taintedPIDs)
	}
	if len(loader.networkPolicies) != 1 {
		t.Fatalf("expected 1 preloaded network policy, got %d", len(loader.networkPolicies))
	}
	got := loader.networkPolicies[0]
	if got.ip != "3.5.140.1" || got.port != 443 || got.decision != bpf.DecisionAllow {
		t.Fatalf("unexpected preloaded network policy: %+v", got)
	}
}

func TestRecordExecTaintProgramsProviderNetworkPoliciesForChild(t *testing.T) {
	dir := t.TempDir()
	store, err := taint.NewStore(config.TaintStatePath(dir))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	cache := taint.NewProviderCache(fakeNetIPResolver{
		records: map[string][]netip.Addr{
			"sts.amazonaws.com": {netip.MustParseAddr("3.5.140.1")},
		},
	}, map[string][]string{
		"aws": {"sts.amazonaws.com"},
	})
	if err := cache.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh() error: %v", err)
	}

	graph := taint.NewGraph(taint.DefaultClassifier{})
	if _, ok := graph.RecordFileRead(100, 1000, "victor", "login", "/usr/bin/aws", "/home/victor/.aws/credentials", time.Unix(1710000000, 0).UTC()); !ok {
		t.Fatal("expected seed file read to taint parent process")
	}

	loader := &fakeLoader{}
	d := &Daemon{
		configDir:     dir,
		taintStore:    store,
		taintGraph:    graph,
		loader:        loader,
		providerCache: cache,
		parentPIDLookup: func(pid uint32) (uint32, error) {
			if pid != 200 {
				t.Fatalf("unexpected pid lookup: %d", pid)
			}
			return 100, nil
		},
	}

	if ok := d.recordExecTaint(200, "/usr/bin/aws", time.Unix(1710000010, 0).UTC()); !ok {
		t.Fatal("expected child exec to inherit taint")
	}

	if len(loader.taintedPIDs) != 1 || loader.taintedPIDs[0] != 200 {
		t.Fatalf("taintedPIDs = %v, want [200]", loader.taintedPIDs)
	}
	if len(loader.networkPolicies) != 1 {
		t.Fatalf("expected 1 preloaded network policy, got %d", len(loader.networkPolicies))
	}
	got := loader.networkPolicies[0]
	if got.tgid != 200 || got.ip != "3.5.140.1" || got.port != 443 || got.decision != bpf.DecisionAllow {
		t.Fatalf("unexpected preloaded network policy: %+v", got)
	}
}

func TestMarkNetworkEventTaintMarksLiveTaintedProcess(t *testing.T) {
	graph := taint.NewGraph(taint.DefaultClassifier{})
	if _, ok := graph.RecordFileRead(900, 1000, "victor", "login", "/usr/bin/aws", "/home/victor/.aws/credentials", time.Unix(1710000000, 0).UTC()); !ok {
		t.Fatal("expected seed file read to taint pid 900")
	}

	d := &Daemon{taintGraph: graph}
	event := events.Event{
		Type:            events.NetworkConnect,
		PID:             900,
		Executable:      "/usr/bin/curl",
		DestinationIP:   "8.8.8.8",
		DestinationPort: 443,
	}

	if ok := d.markNetworkEventTaint(&event); !ok {
		t.Fatal("expected tainted process network event to be marked")
	}
	if !event.Tainted {
		t.Fatal("expected event to be marked tainted")
	}
	if !containsTag(event.ProviderTags, "aws") {
		t.Fatalf("expected aws provider tag, got %v", event.ProviderTags)
	}
	if event.TaintReason == "" {
		t.Fatal("expected taint reason to be populated")
	}
}

func TestMarkNetworkEventTaintIgnoresUntaintedProcess(t *testing.T) {
	d := &Daemon{taintGraph: taint.NewGraph(taint.DefaultClassifier{})}
	event := events.Event{
		Type:            events.NetworkConnect,
		PID:             901,
		Executable:      "/usr/bin/curl",
		DestinationIP:   "8.8.8.8",
		DestinationPort: 443,
	}

	if ok := d.markNetworkEventTaint(&event); ok {
		t.Fatal("expected untainted process network event to be ignored")
	}
	if event.Tainted {
		t.Fatal("expected untainted event to remain clean")
	}
	if len(event.ProviderTags) != 0 {
		t.Fatalf("expected no provider tags, got %v", event.ProviderTags)
	}
}

func TestPrepareNetworkEventRetainsExplicitDecisionForUntaintedProcess(t *testing.T) {
	eventCh := make(chan events.Event, 10)
	processor := events.NewProcessor(eventCh, 5*time.Second, 10000)
	d := &Daemon{
		taintGraph: taint.NewGraph(taint.DefaultClassifier{}),
		processor:  processor,
	}

	when := time.Unix(1710000001, 0).UTC()
	d.observeHostnameLookup(901, "api.openai.com", []netip.Addr{netip.MustParseAddr("8.8.8.8")}, when)

	event := events.Event{
		Type:            events.NetworkConnect,
		PID:             901,
		Executable:      "/usr/bin/curl",
		DestinationIP:   "8.8.8.8",
		DestinationPort: 443,
		Decision:        "denied",
	}

	if ok := d.prepareNetworkEvent(&event, when); !ok {
		t.Fatal("expected explicit network decision to be recorded for untainted process")
	}
	if event.Tainted {
		t.Fatal("expected untainted explicit network event to remain untainted")
	}
	if event.DestinationHost != "api.openai.com" {
		t.Fatalf("DestinationHost = %q, want %q", event.DestinationHost, "api.openai.com")
	}

	recorded, ok := d.processor.RecordEvent(event)
	if !ok {
		t.Fatal("expected explicit network event to be recorded")
	}
	if recorded.Decision != "denied" {
		t.Fatalf("Decision = %q, want %q", recorded.Decision, "denied")
	}
	if prompts := d.processor.PendingPrompts(); len(prompts) != 1 {
		t.Fatalf("expected 1 denied review item for explicit network decision, got %d", len(prompts))
	}
	if logged := d.processor.Events(); len(logged) != 1 {
		t.Fatalf("expected 1 logged event, got %d", len(logged))
	}
}

func TestPrepareNetworkEventKeepsWatchedAllowedEventAllowed(t *testing.T) {
	dir := t.TempDir()
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	if err := store.Save(watchlist.Watchlist{
		Network: []watchlist.WatchlistEntry{{Destination: "github.com:443"}},
	}); err != nil {
		t.Fatalf("Save() error: %v", err)
	}

	d := &Daemon{
		store:      store,
		taintGraph: taint.NewGraph(taint.DefaultClassifier{}),
	}
	event := events.Event{
		Type:            events.NetworkConnect,
		PID:             2763,
		Executable:      "/opt/brave-bin/brave",
		DestinationHost: "github.com",
		DestinationIP:   "140.82.112.3",
		DestinationPort: 443,
		Decision:        "allowed",
	}

	if ok := d.prepareNetworkEvent(&event, time.Unix(1710000001, 0).UTC()); !ok {
		t.Fatal("expected watched allowed network event to be retained")
	}
	if event.Decision != "allowed" {
		t.Fatalf("Decision = %q, want %q", event.Decision, "allowed")
	}
}

func TestPrepareNetworkEventSkipsRuleEnforcementWhenPaused(t *testing.T) {
	dir := t.TempDir()
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	entry, err := store.AddEntry("network", watchlist.WatchlistEntry{Destination: "github.com:443"})
	if err != nil {
		t.Fatalf("AddEntry() error: %v", err)
	}
	if _, err := store.AddRule("network", entry.ID, watchlist.Rule{
		Executable: "/usr/bin/curl",
		Resource:   "github.com:443",
		Decision:   "deny",
	}); err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}

	d := &Daemon{
		store:             store,
		taintGraph:        taint.NewGraph(taint.DefaultClassifier{}),
		config:            config.Config{EnforcementPaused: true},
		enforcementPaused: true,
	}
	event := events.Event{
		Type:            events.NetworkConnect,
		PID:             2763,
		Executable:      "/usr/bin/curl",
		DestinationHost: "github.com",
		DestinationIP:   "140.82.112.3",
		DestinationPort: 443,
		Decision:        "pending",
	}

	if ok := d.prepareNetworkEvent(&event, time.Unix(1710000001, 0).UTC()); !ok {
		t.Fatal("expected watched network event to still be recorded while enforcement is paused")
	}
	if event.Decision != "pending" {
		t.Fatalf("Decision = %q, want %q", event.Decision, "pending")
	}
}

func TestPrepareNetworkEventAnnotatesHostnameFromWatchlistIPFallback(t *testing.T) {
	dir := t.TempDir()
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	entry, _, err := store.FindOrCreateEntry("network", "", "github.com:443")
	if err != nil {
		t.Fatalf("FindOrCreateEntry() error: %v", err)
	}
	if _, err := store.AddRule("network", entry.ID, watchlist.Rule{
		Executable: "/opt/brave-bin/brave",
		Decision:   "allow",
	}); err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}

	d := &Daemon{
		store: store,
		dnsResolver: fakeNetIPResolver{records: map[string][]netip.Addr{
			"github.com": {netip.MustParseAddr("140.82.112.4")},
		}},
	}

	event := events.Event{
		Type:            events.NetworkConnect,
		PID:             2763,
		Executable:      "/opt/brave-bin/brave",
		DestinationIP:   "140.82.112.4",
		DestinationPort: 443,
		Decision:        "allowed",
	}

	if ok := d.prepareNetworkEvent(&event, time.Unix(1710000001, 0).UTC()); !ok {
		t.Fatal("expected explicit allowed network event to be retained")
	}
	if event.DestinationHost != "" {
		t.Fatalf("expected initial uncached call to not block on DNS, got host %q", event.DestinationHost)
	}

	d.ipEnrichWG.Wait()

	event2 := events.Event{
		Type:            events.NetworkConnect,
		PID:             2763,
		Executable:      "/opt/brave-bin/brave",
		DestinationIP:   "140.82.112.4",
		DestinationPort: 443,
		Decision:        "allowed",
	}
	if ok := d.prepareNetworkEvent(&event2, time.Unix(1710000002, 0).UTC()); !ok {
		t.Fatal("expected second allowed network event to be retained")
	}
	if event2.DestinationHost != "github.com" {
		t.Fatalf("DestinationHost after async enrichment = %q, want %q", event2.DestinationHost, "github.com")
	}
}

func TestPrepareNetworkEventOverridesExplicitAllowWithWatchlistDeny(t *testing.T) {
	dir := t.TempDir()
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	entry, _, err := store.FindOrCreateEntry("network", "", "github.com:443")
	if err != nil {
		t.Fatalf("FindOrCreateEntry() error: %v", err)
	}
	if _, err := store.AddRule("network", entry.ID, watchlist.Rule{
		Executable: "/opt/brave-bin/brave",
		Decision:   "deny",
	}); err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}

	d := &Daemon{store: store}
	event := events.Event{
		Type:            events.NetworkConnect,
		PID:             2763,
		Executable:      "/opt/brave-bin/brave",
		DestinationHost: "github.com",
		DestinationIP:   "140.82.114.4",
		DestinationPort: 443,
		Decision:        "allowed",
	}

	if ok := d.prepareNetworkEvent(&event, time.Unix(1710000001, 0).UTC()); !ok {
		t.Fatal("expected explicit network event to be retained")
	}
	if event.Decision != "denied" {
		t.Fatalf("Decision = %q, want %q", event.Decision, "denied")
	}
}

func TestResolveNetworkAccessDecisionMatchesIPRuleWhenHostnamePresent(t *testing.T) {
	dir := t.TempDir()
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	hostEntry, _, err := store.FindOrCreateEntry("network", "", "github.com:443")
	if err != nil {
		t.Fatalf("FindOrCreateEntry(host) error: %v", err)
	}
	if _, err := store.AddRule("network", hostEntry.ID, watchlist.Rule{
		Executable: "/opt/brave-bin/brave",
		Decision:   "allow",
	}); err != nil {
		t.Fatalf("AddRule(host) error: %v", err)
	}
	ipEntry, _, err := store.FindOrCreateEntry("network", "", "140.82.112.4:443")
	if err != nil {
		t.Fatalf("FindOrCreateEntry(ip) error: %v", err)
	}
	if _, err := store.AddRule("network", ipEntry.ID, watchlist.Rule{
		Executable: "/opt/brave-bin/brave",
		Decision:   "deny",
	}); err != nil {
		t.Fatalf("AddRule(ip) error: %v", err)
	}

	d := &Daemon{store: store}
	event := &events.Event{
		Type:            events.NetworkConnect,
		Executable:      "/opt/brave-bin/brave",
		DestinationHost: "github.com",
		DestinationIP:   "140.82.112.4",
		DestinationPort: 443,
	}

	if got := d.resolveNetworkAccessDecision(event); got != "denied" {
		t.Fatalf("resolveNetworkAccessDecision() = %q, want %q", got, "denied")
	}
}

func TestResolveNetworkAccessDecisionMatchesHostOnlyExecutableRule(t *testing.T) {
	dir := t.TempDir()
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	entry, err := store.AddEntry("executables", watchlist.WatchlistEntry{Path: "/usr/bin/curl"})
	if err != nil {
		t.Fatalf("AddEntry() error: %v", err)
	}
	if _, err := store.AddRule("executables", entry.ID, watchlist.Rule{
		Resource: "google.com",
		Type:     "network",
		Decision: "deny",
	}); err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}

	d := &Daemon{store: store}
	event := &events.Event{
		Type:            events.NetworkConnect,
		Executable:      "/usr/bin/curl",
		DestinationHost: "google.com",
		DestinationIP:   "142.250.190.14",
		DestinationPort: 443,
	}

	if got := d.resolveNetworkAccessDecision(event); got != "denied" {
		t.Fatalf("resolveNetworkAccessDecision() = %q, want %q", got, "denied")
	}
}

func TestNetworkEventLogDestinationPrefersHostname(t *testing.T) {
	event := events.Event{
		Type:            events.NetworkConnect,
		DestinationHost: "github.com",
		DestinationIP:   "140.82.112.4",
		DestinationPort: 443,
	}

	if got := networkEventLogDestination(event); got != "github.com:443 (140.82.112.4)" {
		t.Fatalf("networkEventLogDestination() = %q, want %q", got, "github.com:443 (140.82.112.4)")
	}
}

func TestNetworkEventLogDestinationFallsBackToIP(t *testing.T) {
	event := events.Event{
		Type:            events.NetworkConnect,
		DestinationIP:   "140.82.112.4",
		DestinationPort: 443,
	}

	if got := networkEventLogDestination(event); got != "140.82.112.4:443" {
		t.Fatalf("networkEventLogDestination() = %q, want %q", got, "140.82.112.4:443")
	}
}

func TestPrepareNetworkEventDropsUntaintedPendingEvent(t *testing.T) {
	d := &Daemon{taintGraph: taint.NewGraph(taint.DefaultClassifier{})}
	event := events.Event{
		Type:            events.NetworkConnect,
		PID:             901,
		Executable:      "/usr/bin/curl",
		DestinationIP:   "8.8.8.8",
		DestinationPort: 443,
		Decision:        "pending",
	}

	if ok := d.prepareNetworkEvent(&event, time.Unix(1710000001, 0).UTC()); ok {
		t.Fatal("expected untainted pending network event to be dropped")
	}
}

func TestTaintedNetworkEventCreatesPromptWithTaintMetadata(t *testing.T) {
	graph := taint.NewGraph(taint.DefaultClassifier{})
	if _, ok := graph.RecordFileRead(902, 1000, "victor", "login", "/usr/bin/aws", "/home/victor/.aws/credentials", time.Unix(1710000000, 0).UTC()); !ok {
		t.Fatal("expected seed file read to taint pid 902")
	}

	eventCh := make(chan events.Event, 10)
	processor := events.NewProcessor(eventCh, 5*time.Second, 10000)
	d := &Daemon{
		taintGraph: graph,
		processor:  processor,
	}

	event := events.Event{
		Type:            events.NetworkConnect,
		PID:             902,
		Executable:      "/usr/bin/curl",
		DestinationIP:   "8.8.8.8",
		DestinationPort: 443,
		Decision:        "pending",
	}
	if ok := d.prepareNetworkEvent(&event, time.Unix(1710000001, 0).UTC()); !ok {
		t.Fatal("expected tainted process network event to be prepared")
	}

	recorded, ok := d.processor.RecordEvent(event)
	if !ok {
		t.Fatal("expected network event to be recorded")
	}
	if recorded.Decision != "denied" {
		t.Fatalf("Decision = %q, want %q", recorded.Decision, "denied")
	}
	if !recorded.Tainted {
		t.Fatal("expected recorded event to remain tainted")
	}

	prompts := d.processor.PendingPrompts()
	if len(prompts) != 1 {
		t.Fatalf("expected 1 pending prompt, got %d", len(prompts))
	}
	prompt := prompts[0]
	if !prompt.Event.Tainted {
		t.Fatal("expected pending prompt event to be tainted")
	}
	if !containsTag(prompt.Event.ProviderTags, "aws") {
		t.Fatalf("expected aws provider tag, got %v", prompt.Event.ProviderTags)
	}
	if prompt.Event.DestinationIP != "8.8.8.8" || prompt.Event.DestinationPort != 443 {
		t.Fatalf("unexpected prompt destination = %s:%d", prompt.Event.DestinationIP, prompt.Event.DestinationPort)
	}
	if prompt.Event.TaintReason == "" {
		t.Fatal("expected prompt taint reason to be populated")
	}
}

func TestTaintedNetworkEventCreatesPromptWithHostname(t *testing.T) {
	graph := taint.NewGraph(taint.DefaultClassifier{})
	if _, ok := graph.RecordFileRead(902, 1000, "victor", "login", "/usr/bin/aws", "/home/victor/.aws/credentials", time.Unix(1710000000, 0).UTC()); !ok {
		t.Fatal("expected seed file read to taint pid 902")
	}

	eventCh := make(chan events.Event, 10)
	processor := events.NewProcessor(eventCh, 5*time.Second, 10000)
	d := &Daemon{
		taintGraph: graph,
		processor:  processor,
	}

	d.observeHostnameLookup(902, "api.openai.com", []netip.Addr{netip.MustParseAddr("8.8.8.8")}, time.Unix(1710000001, 0).UTC())

	event := events.Event{
		Type:            events.NetworkConnect,
		PID:             902,
		Executable:      "/usr/bin/curl",
		DestinationIP:   "8.8.8.8",
		DestinationPort: 443,
		Decision:        "pending",
	}
	if ok := d.prepareNetworkEvent(&event, time.Unix(1710000002, 0).UTC()); !ok {
		t.Fatal("expected tainted process network event to be prepared")
	}

	recorded, ok := d.processor.RecordEvent(event)
	if !ok {
		t.Fatal("expected network event to be recorded")
	}

	prompts := d.processor.PendingPrompts()
	if len(prompts) != 1 {
		t.Fatalf("expected 1 pending prompt, got %d", len(prompts))
	}
	if recorded.DestinationHost != "api.openai.com" {
		t.Fatalf("recorded destination host = %q, want %q", recorded.DestinationHost, "api.openai.com")
	}
	if prompts[0].Event.DestinationHost != "api.openai.com" {
		t.Fatalf("prompt destination host = %q, want %q", prompts[0].Event.DestinationHost, "api.openai.com")
	}
}

func TestApplyRuleSetsNetworkPolicyForPromptedEvent(t *testing.T) {
	loader := &fakeLoader{}
	d := &Daemon{loader: loader}

	d.applyRule(watchlist.Rule{
		Decision: "allow",
	}, events.Event{
		Type:            events.NetworkConnect,
		PID:             600,
		TGID:            600,
		DestinationIP:   "8.8.8.8",
		DestinationPort: 443,
	})

	if len(loader.networkPolicies) != 1 {
		t.Fatalf("expected 1 network policy call, got %d", len(loader.networkPolicies))
	}
	got := loader.networkPolicies[0]
	if got.tgid != 600 || got.ip != "8.8.8.8" || got.port != 443 || got.decision != bpf.DecisionAllow {
		t.Fatalf("unexpected network policy call: %+v", got)
	}
}

func TestApplyRuleDoesNotMarkPromptedNetworkProcessTainted(t *testing.T) {
	loader := &fakeLoader{}
	d := &Daemon{loader: loader}

	d.applyRule(watchlist.Rule{
		Decision: "allow",
	}, events.Event{
		Type:            events.NetworkConnect,
		PID:             600,
		TGID:            600,
		DestinationIP:   "8.8.8.8",
		DestinationPort: 443,
	})

	if len(loader.networkPolicies) != 1 {
		t.Fatalf("expected 1 network policy call, got %d", len(loader.networkPolicies))
	}
	if len(loader.taintedPIDs) != 0 {
		t.Fatalf("taintedPIDs = %v, want none", loader.taintedPIDs)
	}
}

func TestSyncTaintedProcessNetworkPolicyExpandsHostnamePolicies(t *testing.T) {
	dir := t.TempDir()
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	entry, _, err := store.FindOrCreateEntry("network", "", "api.openai.com:443")
	if err != nil {
		t.Fatalf("FindOrCreateEntry() error: %v", err)
	}
	if _, err := store.AddRule("network", entry.ID, watchlist.Rule{
		Executable: "/usr/bin/curl",
		Decision:   "allow",
	}); err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}

	graph := taint.NewGraph(taint.DefaultClassifier{})
	if _, ok := graph.RecordFileRead(902, 1000, "victor", "login", "/usr/bin/curl", "/home/victor/.aws/credentials", time.Unix(1710000000, 0).UTC()); !ok {
		t.Fatal("expected seed file read to taint pid 902")
	}

	loader := &fakeLoader{}
	d := &Daemon{
		store:      store,
		taintGraph: graph,
		loader:     loader,
		dnsResolver: fakeNetIPResolver{records: map[string][]netip.Addr{
			"api.openai.com": {netip.MustParseAddr("8.8.8.8")},
		}},
	}

	d.syncTaintedProcessNetworkPolicy(902)

	if len(loader.networkPolicies) != 1 {
		t.Fatalf("expected 1 network policy call, got %d", len(loader.networkPolicies))
	}
	got := loader.networkPolicies[0]
	if got.tgid != 902 || got.ip != "8.8.8.8" || got.port != 443 || got.decision != bpf.DecisionAllow {
		t.Fatalf("unexpected network policy call: %+v", got)
	}
}

func TestSyncExecutableNetworkPoliciesPreloadsStoredNetworkPolicyForUntaintedProcess(t *testing.T) {
	dir := t.TempDir()
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	entry, _, err := store.FindOrCreateEntry("network", "", "api.openai.com:443")
	if err != nil {
		t.Fatalf("FindOrCreateEntry() error: %v", err)
	}
	if _, err := store.AddRule("network", entry.ID, watchlist.Rule{
		Executable: "*",
		Decision:   "deny",
	}); err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}

	loader := &fakeLoader{}
	d := &Daemon{
		store:  store,
		loader: loader,
		dnsResolver: fakeNetIPResolver{records: map[string][]netip.Addr{
			"api.openai.com": {netip.MustParseAddr("8.8.8.8")},
		}},
	}

	d.syncExecutableNetworkPolicies(600, "/usr/bin/curl", time.Unix(1710000000, 0).UTC())

	if len(loader.networkPolicies) != 1 {
		t.Fatalf("expected 1 network policy call, got %d", len(loader.networkPolicies))
	}
	got := loader.networkPolicies[0]
	if got.tgid != 600 || got.ip != "8.8.8.8" || got.port != 443 || got.decision != bpf.DecisionDeny {
		t.Fatalf("unexpected network policy call: %+v", got)
	}
	if len(loader.taintedPIDs) != 0 {
		t.Fatalf("taintedPIDs = %v, want none", loader.taintedPIDs)
	}
}

func TestSyncObservedExecutablePoliciesDoesNotInstallPoliciesWhenPaused(t *testing.T) {
	dir := t.TempDir()
	executablePath := filepath.Join(dir, "curl")
	if err := os.WriteFile(executablePath, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatalf("WriteFile(%s): %v", executablePath, err)
	}

	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	entry, _, err := store.FindOrCreateEntry("network", "", "github.com:443")
	if err != nil {
		t.Fatalf("FindOrCreateEntry() error: %v", err)
	}
	if _, err := store.AddRule("network", entry.ID, watchlist.Rule{
		Executable: executablePath,
		Decision:   "deny",
	}); err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}

	loader := &fakeLoader{}
	d := &Daemon{
		store:             store,
		loader:            loader,
		enforcementPaused: true,
	}

	d.syncObservedExecutablePolicies("github.com", []netip.Addr{netip.MustParseAddr("140.82.112.4")})

	if len(loader.executableNetPolicies) != 0 {
		t.Fatalf("expected no executable network policies while enforcement is paused, got %d", len(loader.executableNetPolicies))
	}
}

func TestSyncDNSLookupPoliciesDoesNotInstallPoliciesWhenPaused(t *testing.T) {
	dir := t.TempDir()
	executablePath, err := os.Executable()
	if err != nil {
		t.Fatalf("Executable() error: %v", err)
	}

	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	entry, _, err := store.FindOrCreateEntry("network", "", "github.com:443")
	if err != nil {
		t.Fatalf("FindOrCreateEntry() error: %v", err)
	}
	if _, err := store.AddRule("network", entry.ID, watchlist.Rule{
		Executable: executablePath,
		Decision:   "deny",
	}); err != nil {
		t.Fatalf("AddRule() error: %v", err)
	}

	loader := &fakeLoader{}
	d := &Daemon{
		store:             store,
		loader:            loader,
		enforcementPaused: true,
	}

	d.syncDNSLookupPolicies(uint32(os.Getpid()), "github.com", []netip.Addr{netip.MustParseAddr("140.82.112.4")}, time.Unix(1710000000, 0).UTC())

	if len(loader.networkPolicies) != 0 {
		t.Fatalf("expected no per-process network policies while enforcement is paused, got %d", len(loader.networkPolicies))
	}
}

func TestRecordProcessExitMovesLiveTaintToHistory(t *testing.T) {
	dir := t.TempDir()
	store, err := taint.NewStore(config.TaintStatePath(dir))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	graph := taint.NewGraph(taint.DefaultClassifier{})
	if _, ok := graph.RecordFileRead(700, 1000, "victor", "login", "/usr/bin/aws", "/home/victor/.aws/credentials", time.Unix(1710000000, 0).UTC()); !ok {
		t.Fatal("expected seed file read to taint pid 700")
	}

	d := &Daemon{
		configDir:  dir,
		taintStore: store,
		taintGraph: graph,
	}

	if ok := d.recordProcessExit(700, time.Unix(1710000010, 0).UTC()); !ok {
		t.Fatal("expected recordProcessExit to remove live taint")
	}

	state, err := store.Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if len(state.LiveProcesses) != 0 {
		t.Fatalf("expected 0 live processes, got %d", len(state.LiveProcesses))
	}
	if len(state.HistoricalProcesses) != 1 {
		t.Fatalf("expected 1 historical process, got %d", len(state.HistoricalProcesses))
	}
}

func TestHandleProcessExitSkipsTaintCleanupForNonTaintedProcess(t *testing.T) {
	loader := &fakeLoader{}
	d := &Daemon{
		loader:                     loader,
		taintGraph:                 taint.NewGraph(taint.DefaultClassifier{}),
		processHasSurvivingThreads: func(uint32) bool { return false },
	}

	d.handleProcessExit(900, 900, time.Unix(1710000010, 0).UTC())

	if len(loader.deletedFilePolicies) != 0 {
		t.Fatalf("deletedFilePolicies = %v, want none when process has no tracked file policies", loader.deletedFilePolicies)
	}
	if len(loader.removedNetworks) != 0 {
		t.Fatalf("removedNetworks = %v, want none when process has no tracked network policies", loader.removedNetworks)
	}
	if len(loader.removedTainted) != 0 {
		t.Fatalf("removedTainted = %v, want none", loader.removedTainted)
	}
}

func TestHandleProcessExitSkipsTaintCleanupForThreadExit(t *testing.T) {
	graph := taint.NewGraph(taint.DefaultClassifier{})
	if _, ok := graph.RecordFileRead(700, 1000, "victor", "login", "/usr/bin/aws", "/home/victor/.aws/credentials", time.Unix(1710000000, 0).UTC()); !ok {
		t.Fatal("expected seed file read to taint pid 700")
	}

	loader := &fakeLoader{}
	d := &Daemon{
		loader:     loader,
		taintGraph: graph,
		processHasSurvivingThreads: func(tgid uint32) bool {
			return tgid == 700
		},
	}
	_ = d.setFilePolicyForPID(700, 1, 42, bpf.DecisionAllow)
	_ = d.setNetworkPolicyForPID(700, 2, "1.2.3.4", 443, bpf.DecisionAllow)

	d.handleProcessExit(700, 701, time.Unix(1710000010, 0).UTC())

	if len(loader.deletedFilePolicies) != 0 {
		t.Fatalf("deletedFilePolicies = %v, want none on non-leader thread exit", loader.deletedFilePolicies)
	}
	if len(loader.removedNetworks) != 0 {
		t.Fatalf("removedNetworks = %v, want none", loader.removedNetworks)
	}
	if len(loader.removedTainted) != 0 {
		t.Fatalf("removedTainted = %v, want none", loader.removedTainted)
	}
	if _, ok := d.taintGraph.State().LiveProcesses[700]; !ok {
		t.Fatal("expected pid 700 to remain live-tainted after thread exit")
	}
}

func TestHandleProcessExitCleansUpLeaderProcess(t *testing.T) {
	graph := taint.NewGraph(taint.DefaultClassifier{})
	if _, ok := graph.RecordFileRead(700, 1000, "victor", "login", "/usr/bin/aws", "/home/victor/.aws/credentials", time.Unix(1710000000, 0).UTC()); !ok {
		t.Fatal("expected seed file read to taint pid 700")
	}

	loader := &fakeLoader{}
	d := &Daemon{
		loader:                     loader,
		taintGraph:                 graph,
		processHasSurvivingThreads: func(uint32) bool { return false },
	}
	_ = d.setFilePolicyForPID(700, 1, 42, bpf.DecisionAllow)
	_ = d.setNetworkPolicyForPID(700, 2, "1.2.3.4", 443, bpf.DecisionAllow)

	d.handleProcessExit(700, 700, time.Unix(1710000010, 0).UTC())

	if len(loader.deletedFilePolicies) != 1 || loader.deletedFilePolicies[0] != (fakeDeletedFilePolicy{tgid: 700, dev: 1, inode: 42}) {
		t.Fatalf("deletedFilePolicies = %+v, want [{tgid:700 dev:1 inode:42}]", loader.deletedFilePolicies)
	}
	if len(loader.removedNetworks) != 1 || loader.removedNetworks[0] != 700 {
		t.Fatalf("removedNetworks = %v, want [700]", loader.removedNetworks)
	}
	if len(loader.removedTainted) != 0 {
		t.Fatalf("removedTainted = %v, want empty (kernel audit_process_exit already deletes tainted_pids)", loader.removedTainted)
	}
	if _, ok := d.taintGraph.State().LiveProcesses[700]; ok {
		t.Fatal("expected pid 700 to be removed from live taint after leader exit")
	}
}

func TestHandleProcessExitIgnoresMissingTaintedMarker(t *testing.T) {
	graph := taint.NewGraph(taint.DefaultClassifier{})
	if _, ok := graph.RecordFileRead(700, 1000, "victor", "login", "/usr/bin/aws", "/home/victor/.aws/credentials", time.Unix(1710000000, 0).UTC()); !ok {
		t.Fatal("expected seed file read to taint pid 700")
	}

	loader := &fakeLoader{removeTaintedErr: ebpf.ErrKeyNotExist}
	d := &Daemon{
		loader:                     loader,
		taintGraph:                 graph,
		processHasSurvivingThreads: func(uint32) bool { return false },
	}

	prevWriter := log.Writer()
	prevFlags := log.Flags()
	prevPrefix := log.Prefix()
	var logs bytes.Buffer
	log.SetOutput(&logs)
	log.SetFlags(0)
	log.SetPrefix("")
	defer func() {
		log.SetOutput(prevWriter)
		log.SetFlags(prevFlags)
		log.SetPrefix(prevPrefix)
	}()

	d.handleProcessExit(700, 700, time.Unix(1710000010, 0).UTC())

	if strings.Contains(logs.String(), "warning: removing tainted pid 700") {
		t.Fatalf("expected missing tainted marker to be ignored, got logs %q", logs.String())
	}
	if len(loader.removedTainted) != 0 {
		t.Fatalf("removedTainted = %v, want empty (kernel audit_process_exit already deletes tainted_pids)", loader.removedTainted)
	}
	if _, ok := d.taintGraph.State().LiveProcesses[700]; ok {
		t.Fatal("expected pid 700 to be removed from live taint after exit")
	}
}

func TestDebugLoggingHonorsVerbosity(t *testing.T) {
	prevWriter := log.Writer()
	prevFlags := log.Flags()
	prevPrefix := log.Prefix()
	var logs bytes.Buffer
	log.SetOutput(&logs)
	log.SetFlags(0)
	log.SetPrefix("")
	defer func() {
		log.SetOutput(prevWriter)
		log.SetFlags(prevFlags)
		log.SetPrefix(prevPrefix)
	}()

	infoDaemon := &Daemon{verbosity: VerbosityInfo}
	infoDaemon.debugf("network event pid=%d", 42)
	if got := logs.String(); got != "" {
		t.Fatalf("expected info verbosity to suppress debug logs, got %q", got)
	}

	debugDaemon := &Daemon{verbosity: VerbosityDebug}
	debugDaemon.debugf("network event pid=%d", 42)
	if got := strings.TrimSpace(logs.String()); got != "debug: network event pid=42" {
		t.Fatalf("debug log = %q, want %q", got, "debug: network event pid=42")
	}
}

func TestFormatLiveEventLogFormatsEnrichedEventShapes(t *testing.T) {
	tests := []struct {
		name  string
		event events.Event
		want  string
	}{
		{
			name: "hostname plus ip",
			event: events.Event{
				Timestamp:       time.Unix(1710000000, 0).UTC(),
				Executable:      "/opt/brave-bin/brave",
				PID:             1234,
				DestinationHost: "github.com",
				DestinationIP:   "123.123.123.123",
				DestinationPort: 443,
				Decision:        "denied",
				Tainted:         true,
				ProviderTags:    []string{"aws"},
			},
			want: "16:00:00 | DENIED | /opt/brave-bin/brave (PID: 1234) -> github.com:443 (IP: 123.123.123.123:443) | aws",
		},
		{
			name: "ip only network event",
			event: events.Event{
				Timestamp:       time.Unix(1710000000, 0).UTC(),
				Executable:      "/usr/bin/curl",
				PID:             1234,
				DestinationIP:   "203.0.113.5",
				DestinationPort: 80,
				Decision:        "denied",
				Tainted:         false,
			},
			want: "16:00:00 | DENIED | /usr/bin/curl (PID: 1234) -> 203.0.113.5:80 | clean",
		},
		{
			name: "ipv6 host and ip stay bracketed",
			event: events.Event{
				Timestamp:       time.Unix(1710000000, 0).UTC(),
				Executable:      "/usr/bin/curl",
				PID:             1234,
				DestinationHost: "2001:db8::10",
				DestinationIP:   "2001:db8::20",
				DestinationPort: 443,
				Decision:        "denied",
				Tainted:         false,
			},
			want: "16:00:00 | DENIED | /usr/bin/curl (PID: 1234) -> [2001:db8::10]:443 (IP: [2001:db8::20]:443) | clean",
		},
		{
			name: "file event with full path",
			event: events.Event{
				Timestamp:  time.Unix(1710000000, 0).UTC(),
				Type:       events.FileAccess,
				Executable: "/usr/bin/cat",
				PID:        4321,
				FilePath:   "/home/victor/.ssh/id_rsa",
				Decision:   "denied",
				Tainted:    false,
			},
			want: "16:00:00 | DENIED | /usr/bin/cat (PID: 4321) -> /home/victor/.ssh/id_rsa | clean",
		},
		{
			name: "pid omitted when unavailable",
			event: events.Event{
				Timestamp:       time.Unix(1710000000, 0).UTC(),
				Executable:      "/usr/bin/curl",
				DestinationHost: "api.openai.com",
				DestinationIP:   "104.18.33.45",
				DestinationPort: 443,
				Decision:        "denied",
				Tainted:         false,
			},
			want: "16:00:00 | DENIED | /usr/bin/curl -> api.openai.com:443 (IP: 104.18.33.45:443) | clean",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := formatLiveEventLog(tt.event); got != tt.want {
				t.Fatalf("formatLiveEventLog() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLiveEventDisplayResourcePreservesFilePathWhitespace(t *testing.T) {
	event := events.Event{
		Type:     events.FileAccess,
		FilePath: "  /tmp/secret.txt  ",
	}

	if got := liveEventDisplayResource(event); got != event.FilePath {
		t.Fatalf("liveEventDisplayResource() = %q, want %q", got, event.FilePath)
	}
}

func TestRecordCreatedFileAddsDerivedWatchlistAndPersists(t *testing.T) {
	dir := t.TempDir()
	store, err := taint.NewStore(config.TaintStatePath(dir))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	if _, err := config.Load(dir); err != nil {
		t.Fatalf("config.Load() error: %v", err)
	}

	graph := taint.NewGraph(taint.DefaultClassifier{})
	if _, ok := graph.RecordFileRead(800, 1000, "victor", "login", "/usr/bin/aws", "/home/victor/.aws/credentials", time.Unix(1710000000, 0).UTC()); !ok {
		t.Fatal("expected seed file read to taint pid 800")
	}

	createdPath := filepath.Join(dir, "created.secret")
	if err := os.WriteFile(createdPath, []byte("secret"), 0600); err != nil {
		t.Fatalf("WriteFile() error: %v", err)
	}

	wlStore, wlErr := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if wlErr != nil {
		t.Fatalf("watchlist.NewStore() error: %v", wlErr)
	}

	loader := &fakeLoader{}
	d := &Daemon{
		configDir:  dir,
		store:      wlStore,
		taintStore: store,
		taintGraph: graph,
		watcher:    watchlist.NewManager(""),
		loader:     loader,
		inodeCache: make(map[inodeCacheKey]string),
	}

	event := events.Event{
		PID:        800,
		Executable: "/usr/bin/aws",
		FilePath:   createdPath,
		Type:       events.FileCreate,
	}
	if ok := d.recordCreatedFile(&event, time.Unix(1710000010, 0).UTC()); !ok {
		t.Fatal("expected recordCreatedFile to track derived file")
	}

	state, err := store.Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if _, ok := state.DerivedFiles[createdPath]; !ok {
		t.Fatal("expected derived file to be persisted")
	}
	if got := d.resolveInodePathFromPath(t, createdPath); got != createdPath {
		t.Fatalf("expected created file to be active in inode cache, got %q", got)
	}
}

func (d *Daemon) resolveInodePathFromPath(t *testing.T, path string) string {
	t.Helper()

	entries, err := d.watcher.ResolveGlobs([]string{path})
	if err != nil {
		t.Fatalf("ResolveGlobs(%s) error: %v", path, err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry for %s, got %d", path, len(entries))
	}
	return d.resolveInodePath(entries[0].Dev, entries[0].Inode)
}

func containsTag(tags []string, want string) bool {
	for _, tag := range tags {
		if tag == want {
			return true
		}
	}
	return false
}

type fakeNetIPResolver struct {
	records map[string][]netip.Addr
}

func (f fakeNetIPResolver) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	return f.records[host], nil
}

type countingNetIPResolver struct {
	mu      sync.Mutex
	records map[string][]netip.Addr
	counts  map[string]int
}

func (r *countingNetIPResolver) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	if r.counts == nil {
		r.counts = make(map[string]int)
	}
	r.counts[host]++
	addrs := r.records[host]
	r.mu.Unlock()
	return addrs, nil
}

func (r *countingNetIPResolver) LookupCount(host string) int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.counts == nil {
		return 0
	}
	return r.counts[host]
}

type fakeNetIPResolverFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)

func (f fakeNetIPResolverFunc) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return f(ctx, network, host)
}

func TestApplyWatchlistSyncsAndDiffsExecutableFilePolicy(t *testing.T) {
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "secret.txt")
	exePath := filepath.Join(dir, "reader")
	if err := os.WriteFile(secretPath, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exePath, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}

	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(watchlist.Watchlist{}); err != nil {
		t.Fatal(err)
	}
	entry, err := store.AddEntry("files", watchlist.WatchlistEntry{Path: secretPath})
	if err != nil {
		t.Fatal(err)
	}
	rule1, err := store.AddRule("files", entry.ID, watchlist.Rule{Executable: "*", Decision: "deny"})
	if err != nil {
		t.Fatal(err)
	}
	rule2, err := store.AddRule("files", entry.ID, watchlist.Rule{Executable: exePath, Decision: "allow"})
	if err != nil {
		t.Fatal(err)
	}

	loader := &fakeLoader{}
	d := &Daemon{
		store:      store,
		loader:     loader,
		watcher:    watchlist.NewManager(""),
		inodeCache: make(map[inodeCacheKey]string),
	}

	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("applyWatchlist() error: %v", err)
	}

	loader.mu.Lock()
	gotPolicies := append([]fakeExecutableFilePolicy(nil), loader.executableFilePolicies...)
	loader.mu.Unlock()
	if len(gotPolicies) != 2 {
		t.Fatalf("executableFilePolicies = %+v, want 2 (wildcard + exact)", gotPolicies)
	}

	exeDev, exeIno, ok := d.cachedExecutableIdentity(exePath)
	if !ok {
		t.Fatal("expected exe identity")
	}
	var foundWildcard, foundExact bool
	for _, p := range gotPolicies {
		if p.exeDev == 0 && p.exeInode == 0 && p.decision == bpf.DecisionDeny {
			foundWildcard = true
		}
		if p.exeDev == exeDev && p.exeInode == exeIno && p.decision == bpf.DecisionAllow {
			foundExact = true
		}
	}
	if !foundWildcard || !foundExact {
		t.Fatalf("missing wildcard/exact executable file policy: %+v", gotPolicies)
	}

	// Update exact rule to deny and verify diff updates BPF map
	if err := store.UpdateRule(rule2.ID, watchlist.Rule{Executable: exePath, Decision: "deny"}); err != nil {
		t.Fatal(err)
	}
	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatal(err)
	}
	loader.mu.Lock()
	gotPolicies = append([]fakeExecutableFilePolicy(nil), loader.executableFilePolicies...)
	loader.mu.Unlock()
	for _, p := range gotPolicies {
		if p.exeDev == exeDev && p.exeInode == exeIno && p.decision != bpf.DecisionDeny {
			t.Fatalf("expected updated decision deny, got %d", p.decision)
		}
	}

	// Remove wildcard rule -> deleted from BPF map
	if err := store.RemoveRule(rule1.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatal(err)
	}
	loader.mu.Lock()
	gotPolicies = append([]fakeExecutableFilePolicy(nil), loader.executableFilePolicies...)
	loader.mu.Unlock()
	if len(gotPolicies) != 1 || gotPolicies[0].exeDev != exeDev {
		t.Fatalf("expected only exact rule after removing wildcard, got %+v", gotPolicies)
	}

	// Pausing enforcement clears all executable_file_policy entries
	d.enforcementPaused = true
	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatal(err)
	}
	loader.mu.Lock()
	remaining := len(loader.executableFilePolicies)
	loader.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected 0 executable file policies when paused, got %d", remaining)
	}
}

func TestOrderedRulesPrecedenceInPrepopulateAndNetworkSync(t *testing.T) {
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	exePath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	fileEntry, err := store.AddEntry("files", watchlist.WatchlistEntry{Path: secretPath})
	if err != nil {
		t.Fatal(err)
	}
	// Earlier order=2 deny, later slice element order=1 allow -> order=2 (deny) must win!
	if _, err := store.AddRule("files", fileEntry.ID, watchlist.Rule{Executable: "*", Decision: "deny", Order: 2}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddRule("files", fileEntry.ID, watchlist.Rule{Executable: exePath, Decision: "allow", Order: 1}); err != nil {
		t.Fatal(err)
	}

	netEntry, err := store.AddEntry("network", watchlist.WatchlistEntry{Destination: "example.com:443"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddRule("network", netEntry.ID, watchlist.Rule{Executable: "*", Decision: "deny", Order: 2}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddRule("network", netEntry.ID, watchlist.Rule{Executable: exePath, Decision: "allow", Order: 1}); err != nil {
		t.Fatal(err)
	}

	loader := &fakeLoader{}
	graph := taint.NewGraph(taint.DefaultClassifier{})
	_, _ = graph.RecordFileRead(uint32(os.Getpid()), 1000, "u", "login", exePath, secretPath, time.Now())

	entry, ok := watchlist.NewManager("").ResolveSinglePath(secretPath)
	if !ok {
		t.Fatal("expected ResolveSinglePath")
	}

	d := &Daemon{
		store:       store,
		loader:      loader,
		taintGraph:  graph,
		dnsResolver: fakeNetIPResolver{records: map[string][]netip.Addr{"example.com": {netip.MustParseAddr("93.184.216.34")}}},
		inodeCache:  map[inodeCacheKey]string{newInodeCacheKey(entry.Dev, entry.Inode): secretPath},
	}

	d.prepopulateFilePoliciesForExecutable(1234, exePath, store.Get())
	loader.mu.Lock()
	if len(loader.filePolicies) != 1 || loader.filePolicies[0].decision != bpf.DecisionDeny {
		loader.mu.Unlock()
		t.Fatalf("prepopulate filePolicies = %+v, want 1 deny (order=2 wins)", loader.filePolicies)
	}
	loader.filePolicies = nil
	loader.mu.Unlock()

	pid := uint32(os.Getpid())
	d.syncExecutableNetworkPolicies(pid, exePath, time.Now())
	loader.mu.Lock()
	if len(loader.networkPolicies) == 0 || loader.networkPolicies[len(loader.networkPolicies)-1].decision != bpf.DecisionDeny {
		loader.mu.Unlock()
		t.Fatalf("syncExecutableNetworkPolicies = %+v, want final decision deny", loader.networkPolicies)
	}
	loader.networkPolicies = nil
	loader.mu.Unlock()

	d.syncTaintedProcessNetworkPolicy(pid)
	loader.mu.Lock()
	if len(loader.networkPolicies) == 0 || loader.networkPolicies[len(loader.networkPolicies)-1].decision != bpf.DecisionDeny {
		loader.mu.Unlock()
		t.Fatalf("syncTaintedProcessNetworkPolicy = %+v, want final decision deny", loader.networkPolicies)
	}
	loader.networkPolicies = nil
	loader.mu.Unlock()

	d.syncDNSLookupPolicies(pid, "example.com", []netip.Addr{netip.MustParseAddr("93.184.216.34")}, time.Now())
	loader.mu.Lock()
	if len(loader.networkPolicies) == 0 || loader.networkPolicies[len(loader.networkPolicies)-1].decision != bpf.DecisionDeny {
		loader.mu.Unlock()
		t.Fatalf("syncDNSLookupPolicies = %+v, want final decision deny", loader.networkPolicies)
	}
	loader.mu.Unlock()
}

func TestParseAndHandleForkEvent(t *testing.T) {
	var buf bytes.Buffer
	_ = binary.Write(&buf, nativeEndian, uint32(100))
	_ = binary.Write(&buf, nativeEndian, uint32(200))

	parent, child := parseForkEvent(buf.Bytes())
	if parent != 100 || child != 200 {
		t.Fatalf("parseForkEvent = (%d, %d), want (100, 200)", parent, child)
	}

	dir := t.TempDir()
	taintStore, err := taint.NewStore(config.TaintStatePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	graph := taint.NewGraph(taint.DefaultClassifier{})
	_, _ = graph.RecordFileRead(100, 1000, "victor", "login", "/usr/bin/bash", "/home/victor/.aws/credentials", time.Now())

	cache := taint.NewProviderCache(fakeNetIPResolver{
		records: map[string][]netip.Addr{"sts.amazonaws.com": {netip.MustParseAddr("3.5.140.1")}},
	}, map[string][]string{"aws": {"sts.amazonaws.com"}})
	_ = cache.Refresh(context.Background())

	loader := &fakeLoader{}
	d := &Daemon{
		taintStore:    taintStore,
		taintGraph:    graph,
		loader:        loader,
		providerCache: cache,
	}

	if !d.handleForkEvent(100, 200, time.Now()) {
		t.Fatal("expected handleForkEvent to propagate taint to child")
	}

	state := d.taintGraph.State()
	if _, ok := state.LiveProcesses[200]; !ok {
		t.Fatal("expected child pid 200 in LiveProcesses")
	}
	loaded, err := taintStore.Load()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := loaded.LiveProcesses[200]; !ok {
		t.Fatal("expected child pid 200 persisted in taintStore")
	}
	loader.mu.Lock()
	netCount := len(loader.networkPolicies)
	loader.mu.Unlock()
	if netCount != 1 {
		t.Fatalf("expected child provider network policy to be synced, got %d", netCount)
	}
}

func TestProcessFileEventSkipsTaintOnDeniedAndExemptReads(t *testing.T) {
	dir := t.TempDir()
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(watchlist.Watchlist{}); err != nil {
		t.Fatal(err)
	}
	// Rule 1: deny /usr/bin/cat reading /tmp/denied.secret
	e1, err := store.AddEntry("files", watchlist.WatchlistEntry{Path: "/tmp/denied.secret"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddRule("files", e1.ID, watchlist.Rule{Executable: "/usr/bin/cat", Decision: "deny"}); err != nil {
		t.Fatal(err)
	}
	// Rule 2: allow+NoTaint /usr/bin/trusted reading /tmp/trusted.secret
	e2, err := store.AddEntry("files", watchlist.WatchlistEntry{Path: "/tmp/trusted.secret"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddRule("files", e2.ID, watchlist.Rule{Executable: "/usr/bin/trusted", Decision: "allow", NoTaint: true}); err != nil {
		t.Fatal(err)
	}
	e3, err := store.AddEntry("executables", watchlist.WatchlistEntry{Path: "/bin/bash"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddRule("executables", e3.ID, watchlist.Rule{Resource: "/tmp/bash_history", Type: "file", Decision: "allow", NoTaint: true}); err != nil {
		t.Fatal(err)
	}

	d := &Daemon{
		store:      store,
		loader:     &fakeLoader{},
		taintGraph: taint.NewGraph(taint.DefaultClassifier{}),
	}

	now := time.Now()
	// 1. Denied read must NOT taint (even when incoming BPF decision was pending and resolved to denied)
	deniedEvt := d.processFileEvent(events.Event{
		Type:       events.FileAccess,
		PID:        1001,
		Executable: "/usr/bin/cat",
		FilePath:   "/tmp/denied.secret",
		Decision:   "pending",
	}, now)
	if deniedEvt.Decision != "denied" || deniedEvt.Tainted {
		t.Fatalf("denied event = %+v, want Decision=denied and Tainted=false", deniedEvt)
	}

	// 2. Config TaintExemptReads match must NOT taint
	exemptEvt := d.processFileEvent(events.Event{
		Type:       events.FileAccess,
		PID:        1002,
		Executable: "/bin/bash",
		FilePath:   "/tmp/bash_history",
		Decision:   "allowed",
	}, now)
	if exemptEvt.Tainted {
		t.Fatalf("expected config exempt read to not taint, got %+v", exemptEvt)
	}

	// 3. NoTaint rule match must NOT taint
	noTaintEvt := d.processFileEvent(events.Event{
		Type:       events.FileAccess,
		PID:        1003,
		Executable: "/usr/bin/trusted",
		FilePath:   "/tmp/trusted.secret",
		Decision:   "pending",
	}, now)
	if noTaintEvt.Decision != "allowed" || noTaintEvt.Tainted {
		t.Fatalf("no_taint event = %+v, want Decision=allowed and Tainted=false", noTaintEvt)
	}

	// 4. Normal allowed read DOES taint
	normalEvt := d.processFileEvent(events.Event{
		Type:       events.FileAccess,
		PID:        1004,
		Executable: "/usr/bin/curl",
		FilePath:   "/tmp/other.secret",
		Decision:   "allowed",
	}, now)
	if !normalEvt.Tainted {
		t.Fatalf("expected normal allowed read to taint, got %+v", normalEvt)
	}
}

func TestParseCreateEventWithDFDAndRelativeResolution(t *testing.T) {
	var buf bytes.Buffer
	write := func(v any) {
		_ = binary.Write(&buf, nativeEndian, v)
	}
	write(uint32(os.Getpid()))
	write(uint32(os.Getpid()))
	write(uint32(1000))
	path := make([]byte, 256)
	copy(path, "sub/derived.txt")
	buf.Write(path)
	comm := make([]byte, 16)
	copy(comm, "python3")
	buf.Write(comm)

	// 284 bytes -> fallback dfd -100
	eOld, dfdOld := parseCreateEventWithDFD(buf.Bytes())
	if dfdOld != -100 || eOld.FilePath != "sub/derived.txt" {
		t.Fatalf("284-byte parse = (%+v, %d), want dfd=-100", eOld, dfdOld)
	}

	// 288 bytes -> parses dfd
	write(int32(7))
	eNew, dfdNew := parseCreateEventWithDFD(buf.Bytes())
	if dfdNew != 7 || eNew.FilePath != "sub/derived.txt" {
		t.Fatalf("288-byte parse = (%+v, %d), want dfd=7", eNew, dfdNew)
	}

	// Verify /proc/<pid>/fd/<dfd> resolution with a real open directory fd
	dir := t.TempDir()
	subDir := filepath.Join(dir, "sub")
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatal(err)
	}
	targetFile := filepath.Join(subDir, "derived.txt")
	if err := os.WriteFile(targetFile, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}

	dirFile, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer dirFile.Close()

	graph := taint.NewGraph(taint.DefaultClassifier{})
	pid := uint32(os.Getpid())
	_, _ = graph.RecordFileRead(pid, 1000, "u", "login", "/usr/bin/python3", "/home/u/.aws/credentials", time.Now())

	loader := &fakeLoader{}
	d := &Daemon{
		taintGraph: graph,
		loader:     loader,
		watcher:    watchlist.NewManager(""),
		inodeCache: make(map[inodeCacheKey]string),
	}

	evt := events.Event{
		Type:     events.FileCreate,
		PID:      pid,
		FilePath: "sub/derived.txt",
	}
	if !d.recordCreatedFileWithDFD(&evt, int32(dirFile.Fd()), time.Now()) {
		t.Fatal("expected recordCreatedFileWithDFD to succeed")
	}
	if evt.FilePath != targetFile {
		t.Fatalf("resolved FilePath = %q, want %q", evt.FilePath, targetFile)
	}
	if got := d.resolveInodePathFromPath(t, targetFile); got != targetFile {
		t.Fatalf("expected created file in inodeCache, got %q", got)
	}
	loader.mu.Lock()
	addedCount := len(loader.added)
	loader.mu.Unlock()
	if addedCount != 1 {
		t.Fatalf("expected 1 AddSensitiveInode call, got %d", addedCount)
	}
}

func TestTwoPhaseFastAndBackgroundGlobWalkAndConfigWiring(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.MaxEvents = 321
	cfg.MaxHistoricalProcesses = 45
	cfg.WatchlistRefreshSeconds = 123
	cfg.DNSRefreshSeconds = 45
	cfg.SkipGlobDirs = []string{"skipme"}
	if err := config.Save(dir, cfg); err != nil {
		t.Fatal(err)
	}

	d, err := New(Options{ConfigDir: dir, NoBPF: true})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Shutdown()

	if d.watchlistRefreshInterval != 123*time.Second {
		t.Fatalf("watchlistRefreshInterval = %v, want 123s", d.watchlistRefreshInterval)
	}
	if d.resolvedNetworkRefreshInterval != 45*time.Second {
		t.Fatalf("resolvedNetworkRefreshInterval = %v, want 45s", d.resolvedNetworkRefreshInterval)
	}
	if dn, ok := d.notifier.(*desktopNotifier); ok {
		wantURL := "http://127.0.0.1:8844#token=" + d.token + "&route=policies"
		if got := dn.policyEditorURL(); got != wantURL {
			t.Fatalf("policyEditorURL() = %q, want %q", got, wantURL)
		}
	}
	// Verify two-phase split + backgroundInodes preservation + completion cleanup
	home := t.TempDir()
	fastFile := filepath.Join(home, "fast.secret")
	bgDir := filepath.Join(home, "proj")
	bgFile := filepath.Join(bgDir, ".env")
	skippedDir := filepath.Join(home, "skipme")
	skippedFile := filepath.Join(skippedDir, ".env")
	for _, p := range []string{fastFile, bgFile, skippedFile} {
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	mgr := watchlist.NewManager(home)
	mgr.SetSkipDirs([]string{"skipme"})
	loader := &fakeLoader{}
	d2 := &Daemon{
		watcher: mgr,
		loader:  loader,
	}

	wl := watchlist.Watchlist{
		Files: []watchlist.WatchlistEntry{
			{Path: fastFile},
			{Path: filepath.Join(home, "**", ".env")},
		},
	}
	if err := d2.applyWatchlist(wl); err != nil {
		t.Fatalf("applyWatchlist() error: %v", err)
	}
	defer d2.Shutdown()

	// Fast file must be present immediately
	fastEntries, _ := mgr.ResolveGlobs([]string{fastFile})
	if got := d2.resolveInodePath(fastEntries[0].Dev, fastEntries[0].Inode); got != fastFile {
		t.Fatalf("fast file missing from inodeCache immediately: got %q", got)
	}

	// Wait for background walk to discover bgFile
	bgEntry, ok := mgr.ResolveSinglePath(bgFile)
	if !ok {
		t.Fatal("expected ResolveSinglePath(bgFile)")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if got := d2.resolveInodePath(bgEntry.Dev, bgEntry.Inode); got == bgFile {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := d2.resolveInodePath(bgEntry.Dev, bgEntry.Inode); got != bgFile {
		t.Fatalf("background file not added to inodeCache: got %q", got)
	}
	// Skipped dir file must NOT be added
	skipEntry, _ := mgr.ResolveSinglePath(skippedFile)
	if got := d2.resolveInodePath(skipEntry.Dev, skipEntry.Inode); !strings.HasPrefix(got, "inode:") {
		t.Fatalf("skipped dir file should not be watched, got %q", got)
	}

	// Reload while keeping ** pattern must preserve bgEntry without temporary gap
	d2.stopBackgroundGlobWalk()
	fastFile2 := filepath.Join(home, "fast2.secret")
	if err := os.WriteFile(fastFile2, []byte("y"), 0600); err != nil {
		t.Fatal(err)
	}
	wl2 := watchlist.Watchlist{
		Files: []watchlist.WatchlistEntry{
			{Path: fastFile2},
			{Path: filepath.Join(home, "**", ".env")},
		},
	}
	if err := d2.applyWatchlist(wl2); err != nil {
		t.Fatal(err)
	}
	if got := d2.resolveInodePath(bgEntry.Dev, bgEntry.Inode); got != bgFile {
		t.Fatalf("background inode lost during reload: got %q", got)
	}
	d2.stopBackgroundGlobWalk()
}

func TestWatchWatchlistLoopSkipsSelfTriggeredReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "watchlist.yaml")
	store, err := watchlist.NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(watchlist.Watchlist{}); err != nil {
		t.Fatal(err)
	}

	// Verify HasChangedOnDisk is false immediately after store.Save
	changed, err := store.HasChangedOnDisk()
	if err != nil || changed {
		t.Fatalf("HasChangedOnDisk() = (%v, %v), want (false, nil)", changed, err)
	}

	d := &Daemon{
		configDir:  dir,
		store:      store,
		watcher:    watchlist.NewManager(""),
		inodeCache: make(map[inodeCacheKey]string),
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		d.watchWatchlistLoop(ctx)
		close(done)
	}()
	time.Sleep(25 * time.Millisecond)

	// Internal API save updates lastDiskHash -> watcher should NOT reload
	secret := filepath.Join(dir, "internal.secret")
	_ = os.WriteFile(secret, []byte("x"), 0600)
	if err := store.Save(watchlist.Watchlist{Files: []watchlist.WatchlistEntry{{Path: secret}}}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)

	// Because watchWatchlistLoop skipped self-triggered reload, inodeCache wasn't populated by the watcher loop
	entry, _ := d.watcher.ResolveSinglePath(secret)
	if got := d.resolveInodePath(entry.Dev, entry.Inode); !strings.HasPrefix(got, "inode:") {
		t.Fatalf("expected watchWatchlistLoop to skip internal Save reload, got %q", got)
	}

	cancel()
	<-done
}

func TestWatchSensitiveDirsLoopHandlesAtomicReplacement(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "credentials")
	tmp := filepath.Join(dir, "credentials.tmp")
	if err := os.WriteFile(target, []byte("v1"), 0600); err != nil {
		t.Fatal(err)
	}

	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(watchlist.Watchlist{Files: []watchlist.WatchlistEntry{{Path: target}}}); err != nil {
		t.Fatal(err)
	}

	loader := &fakeLoader{}
	d := &Daemon{
		configDir:          dir,
		store:              store,
		loader:             loader,
		watcher:            watchlist.NewManager(""),
		sensitiveDirSyncCh: make(chan struct{}, 1),
	}
	if err := d.loadWatchlist(); err != nil {
		t.Fatal(err)
	}

	oldEntry, ok := d.watcher.ResolveSinglePath(target)
	if !ok {
		t.Fatal("expected initial target entry")
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		d.watchSensitiveDirsLoop(ctx)
		close(done)
	}()
	time.Sleep(30 * time.Millisecond)

	// Simulate atomic replacement (`aws configure` / `vim`)
	if err := os.WriteFile(tmp, []byte("v2"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, target); err != nil {
		t.Fatal(err)
	}

	newEntry, ok := d.watcher.ResolveSinglePath(target)
	if !ok {
		t.Fatal("expected replaced target entry")
	}
	if newEntry.Inode == oldEntry.Inode {
		t.Fatal("expected atomic rename to change inode")
	}

	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if got := d.resolveInodePath(newEntry.Dev, newEntry.Inode); got == target {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	<-done

	if got := d.resolveInodePath(newEntry.Dev, newEntry.Inode); got != target {
		t.Fatalf("expected replaced inode %d to be in inodeCache, got %q", newEntry.Inode, got)
	}
	if got := d.resolveInodePath(oldEntry.Dev, oldEntry.Inode); !strings.HasPrefix(got, "inode:") {
		t.Fatalf("expected old inode %d to be removed from inodeCache, got %q", oldEntry.Inode, got)
	}
}

func TestSeedResolveHostnameParallelWithTimeoutAndNonBlockingLookup(t *testing.T) {
	slowResolver := fakeNetIPResolverFunc(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(10 * time.Second):
			return nil, nil
		}
	})
	fastResolver := fakeNetIPResolverFunc(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("1.2.3.4")}, nil
	})

	d := &Daemon{
		dnsResolver:   slowResolver,
		seedResolvers: []taint.NetIPResolver{slowResolver, fastResolver},
	}

	start := time.Now()
	addrs := d.seedResolveHostname("example.org", time.Now())
	elapsed := time.Since(start)
	if len(addrs) != 1 || addrs[0].String() != "1.2.3.4" {
		t.Fatalf("addrs = %v, want [1.2.3.4]", addrs)
	}
	// Two rounds max (round 0 gets 1.2.3.4, round 1 hits 1.5s timeout on slowResolver)
	if elapsed > 3500*time.Millisecond {
		t.Fatalf("seedResolveHostname took %v, expected <= ~3s with parallel 1.5s timeouts", elapsed)
	}

	// Non-blocking matchWatchlistHostnameByIP when dnsResolver is slow
	dir := t.TempDir()
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	_ = store.Save(watchlist.Watchlist{Network: []watchlist.WatchlistEntry{{Destination: "slow.example:443"}}})
	d2 := &Daemon{
		store:       store,
		dnsResolver: slowResolver,
	}
	start2 := time.Now()
	if got := d2.matchWatchlistHostnameByIP("9.9.9.9", 443, time.Now()); got != "" {
		t.Fatalf("expected empty cache-miss result, got %q", got)
	}
	if time.Since(start2) > 100*time.Millisecond {
		t.Fatalf("matchWatchlistHostnameByIP blocked for %v", time.Since(start2))
	}
	// Cancel context / wait briefly isn't needed to fail, just ensure no panic
}

func TestTaintSaveLeadingTrailingThrottleAndShutdownFlush(t *testing.T) {
	dir := t.TempDir()
	store, err := taint.NewStore(config.TaintStatePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	graph := taint.NewGraph(taint.DefaultClassifier{})
	d := &Daemon{
		taintStore: store,
		taintGraph: graph,
	}

	// First save (leading edge) writes immediately
	_, _ = graph.RecordFileRead(101, 1000, "u", "login", "/usr/bin/cat", "/tmp/a.secret", time.Now())
	d.saveTaintState()
	loaded1, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := loaded1.LiveProcesses[101]; !ok {
		t.Fatal("expected leading-edge save to persist pid 101 immediately")
	}

	// Second save within 250ms is deferred to trailing timer, then flushed synchronously by Shutdown()
	_, _ = graph.RecordFileRead(102, 1000, "u", "login", "/usr/bin/cat", "/tmp/b.secret", time.Now())
	d.saveTaintState()
	loaded2, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := loaded2.LiveProcesses[102]; ok {
		t.Fatal("expected burst save within 250ms to be throttled before flush")
	}

	d.Shutdown()
	loaded3, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := loaded3.LiveProcesses[102]; !ok {
		t.Fatal("expected Shutdown() to flush throttled taint state synchronously")
	}
}

func TestDaemonUntaintRemoveDerivedFileAndClearTaint(t *testing.T) {
	dir := t.TempDir()
	taintStore, err := taint.NewStore(config.TaintStatePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	wlStore, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	persistedFile := filepath.Join(dir, "persisted.secret")
	derivedOnlyFile := filepath.Join(dir, "derived.secret")
	for _, p := range []string{persistedFile, derivedOnlyFile} {
		if err := os.WriteFile(p, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := wlStore.Save(watchlist.Watchlist{Files: []watchlist.WatchlistEntry{{Path: persistedFile}}}); err != nil {
		t.Fatal(err)
	}

	graph := taint.NewGraph(taint.DefaultClassifier{})
	_, _ = graph.RecordFileRead(501, 1000, "u", "login", "/usr/bin/aws", persistedFile, time.Now())
	_, _ = graph.RecordFileRead(502, 1000, "u", "login", "/usr/bin/aws", persistedFile, time.Now())
	_, _ = graph.RecordCreatedFile(501, derivedOnlyFile, time.Now())
	_, _ = graph.RecordCreatedFile(502, persistedFile, time.Now())

	loader := &fakeLoader{}
	d := &Daemon{
		store:      wlStore,
		taintStore: taintStore,
		taintGraph: graph,
		loader:     loader,
		watcher:    watchlist.NewManager(""),
	}
	_ = d.loadWatchlist()

	// Add derivedOnlyFile into inodeCache
	derivedEntry, _ := d.watcher.ResolveSinglePath(derivedOnlyFile)
	d.inodeMu.Lock()
	d.inodeCache[newInodeCacheKey(derivedEntry.Dev, derivedEntry.Inode)] = derivedOnlyFile
	d.inodeMu.Unlock()

	_ = d.setNetworkPolicyForPID(501, 2, "1.2.3.4", 443, bpf.DecisionDeny)
	_ = d.setNetworkPolicyForPID(502, 2, "1.2.3.4", 443, bpf.DecisionDeny)

	removed, err := d.UntaintProcess(501)
	if err != nil || !removed {
		t.Fatalf("UntaintProcess(501) = (%v, %v), want (true, nil)", removed, err)
	}
	if _, ok := d.taintGraph.State().LiveProcesses[501]; ok {
		t.Fatal("expected pid 501 removed from LiveProcesses")
	}

	// Remove derivedOnlyFile -> must remove inode from BPF sensitive_inodes
	removedFile, err := d.RemoveDerivedFile(derivedOnlyFile)
	if err != nil || !removedFile {
		t.Fatalf("RemoveDerivedFile(derivedOnlyFile) = (%v, %v), want (true, nil)", removedFile, err)
	}
	loader.mu.Lock()
	removedInodes := append([]inodeCacheKey(nil), loader.removed...)
	loader.mu.Unlock()
	if len(removedInodes) != 1 || removedInodes[0] != newInodeCacheKey(derivedEntry.Dev, derivedEntry.Inode) {
		t.Fatalf("expected unwatched derived inode removed, got %+v", removedInodes)
	}

	// ClearTaint -> clears remaining live pid 502 & persistedFile from DerivedFiles,
	// while keeping persistedFile in inodeCache because it's still in persistent watchlist!
	if err := d.ClearTaint(); err != nil {
		t.Fatalf("ClearTaint() error: %v", err)
	}
	state := d.taintGraph.State()
	if len(state.LiveProcesses) != 0 || len(state.DerivedFiles) != 0 {
		t.Fatalf("expected empty live processes and derived files after ClearTaint, got %+v", state)
	}
	persistedEntry, _ := d.watcher.ResolveSinglePath(persistedFile)
	if got := d.resolveInodePath(persistedEntry.Dev, persistedEntry.Inode); got != persistedFile {
		t.Fatalf("expected persistently watched file to stay in inodeCache after ClearTaint, got %q", got)
	}
}

func TestCachedExecutableIdentityReusesWatcherAndCache(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "tool")
	if err := os.WriteFile(exe, []byte("v1"), 0755); err != nil {
		t.Fatal(err)
	}

	d := &Daemon{
		watcher: watchlist.NewManager(""),
	}
	dev1, ino1, ok1 := d.cachedExecutableIdentity(exe)
	if !ok1 || ino1 == 0 {
		t.Fatalf("first cachedExecutableIdentity failed: (%d, %d, %v)", dev1, ino1, ok1)
	}

	dev2, ino2, ok2 := d.cachedExecutableIdentity(exe)
	if !ok2 || dev2 != dev1 || ino2 != ino1 {
		t.Fatalf("second cachedExecutableIdentity mismatch: (%d, %d, %v)", dev2, ino2, ok2)
	}
}

func TestPTRSpoofingRejectedWithoutForwardConfirmationAndNeverInstallsPolicies(t *testing.T) {
	dir := t.TempDir()
	exePath := filepath.Join(dir, "curl")
	if err := os.WriteFile(exePath, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}

	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	if err := store.Save(watchlist.Watchlist{
		Network: []watchlist.WatchlistEntry{{
			Destination: "api.github.com:443",
			Rules: []watchlist.Rule{{
				Executable: exePath,
				Decision:   "allow",
			}},
		}},
	}); err != nil {
		t.Fatalf("Save() error: %v", err)
	}

	realIP := netip.MustParseAddr("140.82.112.6")
	attackerIP := netip.MustParseAddr("198.51.100.77")
	legitSubIP := netip.MustParseAddr("140.82.112.99")

	resolver := fakeNetIPResolver{records: map[string][]netip.Addr{
		"api.github.com":     {realIP},
		"cdn.api.github.com": {legitSubIP},
	}}

	loader := &fakeLoader{}
	d := &Daemon{
		store:              store,
		loader:             loader,
		dnsResolver:        resolver,
		trustedDNSResolver: resolver,
		networkWatchCache:  make(map[networkWatchCacheKey]struct{}),
		networkWatchHosts:  map[string]map[uint16]struct{}{"api.github.com": {443: {}}},
		ptrLookup: func(_ context.Context, ip string) ([]string, error) {
			switch ip {
			case attackerIP.String():
				// Attacker controls PTR record claiming to be api.github.com.
				return []string{"api.github.com."}, nil
			case legitSubIP.String():
				// Legitimate subdomain whose forward DNS confirms legitSubIP.
				return []string{"cdn.api.github.com."}, nil
			default:
				return nil, nil
			}
		},
	}

	when := time.Unix(1710000000, 0).UTC()
	evt := events.Event{
		Type:            events.NetworkConnect,
		PID:             4242,
		Executable:      exePath,
		DestinationIP:   attackerIP.String(),
		DestinationPort: 443,
		Decision:        "denied",
	}
	d.annotateNetworkEventHostname(&evt, when)
	d.ipEnrichWG.Wait()

	// Attacker IP must NOT be cached in byHost even though PTR returned api.github.com.
	for _, cached := range d.ensureHostnameLookupCache().LookupHost("api.github.com", when) {
		if cached == attackerIP {
			t.Fatalf("spoofed PTR IP %s was cached for api.github.com", attackerIP)
		}
	}
	if len(loader.executableNetPolicies) != 0 || len(loader.networkPolicies) != 0 || len(loader.networkWatchlist) != 0 {
		t.Fatalf("PTR enrichment must not install BPF policies/watches, got exeNet=%+v net=%+v watch=%+v",
			loader.executableNetPolicies, loader.networkPolicies, loader.networkWatchlist)
	}

	// Legitimate FCrDNS-confirmed PTR caches for display, and annotateNetworkEventHostname
	// sets DestinationHost ONLY for display without installing BPF policies.
	evtLegit := events.Event{
		Type:            events.NetworkConnect,
		PID:             4242,
		Executable:      exePath,
		DestinationIP:   legitSubIP.String(),
		DestinationPort: 443,
		Decision:        "denied",
	}
	d.annotateNetworkEventHostname(&evtLegit, when)
	d.ipEnrichWG.Wait()

	evtLegit2 := evtLegit
	d.annotateNetworkEventHostname(&evtLegit2, when.Add(time.Second))
	if evtLegit2.DestinationHost != "api.github.com" {
		t.Fatalf("DestinationHost after FCrDNS = %q, want %q", evtLegit2.DestinationHost, "api.github.com")
	}
	if len(loader.executableNetPolicies) != 0 || len(loader.networkPolicies) != 0 || len(loader.networkWatchlist) != 0 {
		t.Fatalf("annotateNetworkEventHostname must never mint BPF policies/watches, got exeNet=%+v net=%+v watch=%+v",
			loader.executableNetPolicies, loader.networkPolicies, loader.networkWatchlist)
	}

	// Even an FCrDNS-confirmed subdomain PTR IP must NEVER leak into the trusted
	// forward-DNS cache (LookupHost / resolveObservedHostname) or gain BPF allow
	// policies when refreshResolvedNetworkState runs.
	for _, cached := range d.ensureHostnameLookupCache().LookupHost("api.github.com", when.Add(time.Second)) {
		if cached == legitSubIP {
			t.Fatalf("FCrDNS subdomain PTR IP %s leaked into trusted LookupHost cache", legitSubIP)
		}
	}
	for _, resolved := range d.resolveObservedHostname("api.github.com", when.Add(time.Second)) {
		if resolved == legitSubIP {
			t.Fatalf("FCrDNS subdomain PTR IP %s leaked into resolveObservedHostname", legitSubIP)
		}
	}
	if err := d.refreshResolvedNetworkState(when.Add(2 * time.Second)); err != nil {
		t.Fatalf("refreshResolvedNetworkState() error: %v", err)
	}
	for _, p := range loader.executableNetPolicies {
		if p.ip == legitSubIP.String() {
			t.Fatalf("FCrDNS subdomain PTR IP %s was promoted into executable_network_policy: %+v", legitSubIP, p)
		}
	}
	for _, p := range loader.networkPolicies {
		if p.ip == legitSubIP.String() {
			t.Fatalf("FCrDNS subdomain PTR IP %s was promoted into network_policy: %+v", legitSubIP, p)
		}
	}
	for _, w := range loader.networkWatchlist {
		if w.ip == legitSubIP.String() {
			t.Fatalf("FCrDNS subdomain PTR IP %s was promoted into network_watchlist: %+v", legitSubIP, w)
		}
	}
}

func TestObserveHostnameLookupRejectsUntrustedAttackerIPs(t *testing.T) {
	dir := t.TempDir()
	exePath := filepath.Join(dir, "curl")
	if err := os.WriteFile(exePath, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}

	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	if err := store.Save(watchlist.Watchlist{
		Network: []watchlist.WatchlistEntry{{
			Destination: "api.github.com:443",
			Rules: []watchlist.Rule{{
				Executable: exePath,
				Decision:   "allow",
			}},
		}},
	}); err != nil {
		t.Fatalf("Save() error: %v", err)
	}

	realIP := netip.MustParseAddr("140.82.112.6")
	attackerIP := netip.MustParseAddr("198.51.100.88")

	loader := &fakeLoader{}
	d := &Daemon{
		store:             store,
		loader:            loader,
		networkWatchCache: make(map[networkWatchCacheKey]struct{}),
		networkWatchHosts: map[string]map[uint16]struct{}{"api.github.com": {443: {}}},
		dnsResolver: fakeNetIPResolver{records: map[string][]netip.Addr{
			"api.github.com": {realIP},
		}},
		strictExecutableLookup: func(uint32) string { return exePath },
	}

	when := time.Unix(1710000000, 0).UTC()
	d.observeHostnameLookup(555, "api.github.com", []netip.Addr{attackerIP}, when)

	// Attacker IP must NEVER be in global byHost, network_watchlist, executable_network_policy, or per-PID network_policy.
	for _, cached := range d.ensureHostnameLookupCache().LookupHost("api.github.com", when) {
		if cached == attackerIP {
			t.Fatalf("attacker IP %s polluted global byHost cache", attackerIP)
		}
	}
	for _, w := range loader.networkWatchlist {
		if w.ip == attackerIP.String() {
			t.Fatalf("attacker IP %s inserted into BPF network_watchlist", attackerIP)
		}
	}
	for _, p := range loader.executableNetPolicies {
		if p.ip == attackerIP.String() {
			t.Fatalf("attacker IP %s inserted into BPF executable_network_policy", attackerIP)
		}
	}
	for _, p := range loader.networkPolicies {
		if p.ip == attackerIP.String() {
			t.Fatalf("attacker IP %s inserted into BPF network_policy", attackerIP)
		}
	}

	// Daemon-resolved trusted IP MUST be installed for CDN/round-robin coverage.
	foundRealWatch := false
	for _, w := range loader.networkWatchlist {
		if w.ip == realIP.String() && w.port == 443 {
			foundRealWatch = true
		}
	}
	if !foundRealWatch {
		t.Fatalf("expected daemon-resolved IP %s in network_watchlist, got %+v", realIP, loader.networkWatchlist)
	}
	foundRealExePolicy := false
	for _, p := range loader.executableNetPolicies {
		if p.ip == realIP.String() && p.port == 443 && p.decision == bpf.DecisionAllow {
			foundRealExePolicy = true
		}
	}
	if !foundRealExePolicy {
		t.Fatalf("expected daemon-resolved IP %s in executable_network_policy, got %+v", realIP, loader.executableNetPolicies)
	}

	// Per-PID observability still recognizes the reported IP for that PID only.
	if host, ok := d.ensureHostnameLookupCache().MatchProcessIP(555, attackerIP.String(), when); !ok || host != "api.github.com" {
		t.Fatalf("MatchProcessIP(555, attackerIP) = (%q, %v), want (api.github.com, true)", host, ok)
	}
	if host, ok := d.ensureHostnameLookupCache().MatchProcessIP(999, attackerIP.String(), when); ok {
		t.Fatalf("unexpected cross-process MatchProcessIP(999): %q", host)
	}
}

func TestHandleProcessExitDefersCleanupWhileThreadsSurvive(t *testing.T) {
	graph := taint.NewGraph(taint.DefaultClassifier{})
	when := time.Unix(1710000000, 0).UTC()
	if _, ok := graph.RecordFileRead(700, 1000, "victor", "login", "/usr/bin/aws", "/home/victor/.aws/credentials", when); !ok {
		t.Fatal("expected seed file read to taint pid 700")
	}

	surviving := true
	loader := &fakeLoader{}
	d := &Daemon{
		loader:     loader,
		taintGraph: graph,
		processHasSurvivingThreads: func(tgid uint32) bool {
			return tgid == 700 && surviving
		},
	}
	_ = d.setFilePolicyForPID(700, 1, 42, bpf.DecisionAllow)
	_ = d.setNetworkPolicyForPID(700, 2, "1.2.3.4", 443, bpf.DecisionAllow)
	d.ensureHostnameLookupCache().StoreProcessLookup(700, "example.com", []netip.Addr{netip.MustParseAddr("1.2.3.4")}, when)

	// Main thread exits while worker thread 701 is still alive: must NOT untaint.
	d.handleProcessExit(700, 700, when.Add(time.Second))

	if _, ok := d.taintGraph.State().LiveProcesses[700]; !ok {
		t.Fatal("expected pid 700 to stay tainted while worker threads survive")
	}
	if len(loader.removedTainted) != 0 || len(loader.deletedFilePolicies) != 0 || len(loader.removedNetworks) != 0 {
		t.Fatalf("expected no BPF cleanup while threads survive, got tainted=%v file=%v net=%v",
			loader.removedTainted, loader.deletedFilePolicies, loader.removedNetworks)
	}

	// Now last worker thread 701 exits and no threads remain: deferred cleanup must run.
	surviving = false
	d.handleProcessExit(700, 701, when.Add(2*time.Second))

	if _, ok := d.taintGraph.State().LiveProcesses[700]; ok {
		t.Fatal("expected pid 700 to be untainted after last surviving thread exited")
	}
	if len(loader.removedTainted) != 0 {
		t.Fatalf("removedTainted = %v, want empty (kernel audit_process_exit already deletes tainted_pids)", loader.removedTainted)
	}
	if len(loader.deletedFilePolicies) != 1 || len(loader.removedNetworks) != 1 {
		t.Fatalf("expected file and network policies deleted, got file=%+v net=%+v",
			loader.deletedFilePolicies, loader.removedNetworks)
	}
	if _, ok := d.ensureHostnameLookupCache().MatchProcessIP(700, "1.2.3.4", when.Add(2*time.Second)); ok {
		t.Fatal("expected exited pid 700 to be removed from hostnameLookupCache")
	}
}

func TestSyncExecutableFilePoliciesUsesDecisionAllowNoTaintForExemptRules(t *testing.T) {
	dir := t.TempDir()
	exePath := filepath.Join(dir, "bash")
	if err := os.WriteFile(exePath, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	secretNoTaint := filepath.Join(dir, "no_taint.secret")
	secretNormal := filepath.Join(dir, "normal.secret")
	secretConfigExempt := filepath.Join(dir, "bash_history")
	secretConfigDenied := filepath.Join(dir, "denied_history")
	for _, p := range []string{secretNoTaint, secretNormal, secretConfigExempt, secretConfigDenied} {
		if err := os.WriteFile(p, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	wl := watchlist.Watchlist{
		Files: []watchlist.WatchlistEntry{
			{
				Path: secretNoTaint,
				Rules: []watchlist.Rule{{
					Executable: exePath,
					Decision:   "allow",
					NoTaint:    true,
				}},
			},
			{
				Path: secretNormal,
				Rules: []watchlist.Rule{{
					Executable: exePath,
					Decision:   "allow",
				}},
			},
			{Path: secretConfigExempt},
			{
				Path: secretConfigDenied,
				Rules: []watchlist.Rule{{
					Executable: exePath,
					Decision:   "deny",
					Order:      2,
				}},
			},
		},
		Executables: []watchlist.WatchlistEntry{
			{
				Path: exePath,
				Rules: []watchlist.Rule{
					{
						Resource: secretConfigExempt,
						Type:     "file",
						Decision: "allow",
						NoTaint:  true,
						Order:    1,
					},
					{
						Resource: secretConfigDenied,
						Type:     "file",
						Decision: "allow",
						NoTaint:  true,
						Order:    1,
					},
					{
						Resource: secretConfigDenied,
						Type:     "file",
						Decision: "deny",
						Order:    2,
					},
				},
			},
		},
	}
	if err := store.Save(wl); err != nil {
		t.Fatal(err)
	}

	loader := &fakeLoader{}
	d := &Daemon{
		store:   store,
		loader:  loader,
		watcher: watchlist.NewManager(""),
	}

	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("applyWatchlist() error: %v", err)
	}

	decisionFor := func(path string) (uint8, bool) {
		entry, ok := d.watcher.ResolveSinglePath(path)
		if !ok {
			t.Fatalf("ResolveSinglePath(%s) failed", path)
		}
		for _, p := range loader.executableFilePolicies {
			if p.fileDev == entry.Dev && p.fileInode == entry.Inode {
				return p.decision, true
			}
		}
		return 0, false
	}

	if got, ok := decisionFor(secretNoTaint); !ok || got != bpf.DecisionAllowNoTaint {
		t.Fatalf("secretNoTaint decision = (%d, %v), want (%d, true)", got, ok, bpf.DecisionAllowNoTaint)
	}
	if got, ok := decisionFor(secretNormal); !ok || got != bpf.DecisionAllow {
		t.Fatalf("secretNormal decision = (%d, %v), want (%d, true)", got, ok, bpf.DecisionAllow)
	}
	if got, ok := decisionFor(secretConfigExempt); !ok || got != bpf.DecisionAllowNoTaint {
		t.Fatalf("secretConfigExempt decision = (%d, %v), want (%d, true)", got, ok, bpf.DecisionAllowNoTaint)
	}
	if got, ok := decisionFor(secretConfigDenied); !ok || got != bpf.DecisionDeny {
		t.Fatalf("secretConfigDenied decision = (%d, %v), want (%d, true)", got, ok, bpf.DecisionDeny)
	}
	if got := bpfDecisionName(bpf.DecisionAllowNoTaint); got != "allowed" {
		t.Fatalf("bpfDecisionName(DecisionAllowNoTaint) = %q, want %q", got, "allowed")
	}
}

func TestApplyWatchlistResolvesDerivedFilesWithGlobMetacharactersLiterally(t *testing.T) {
	dir := t.TempDir()
	literalPath := filepath.Join(dir, "secret[1]*?.txt")
	decoyPath := filepath.Join(dir, "secret1xx.txt")
	for _, p := range []string{literalPath, decoyPath} {
		if err := os.WriteFile(p, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	graph := taint.NewGraph(taint.DefaultClassifier{})
	when := time.Now()
	_, _ = graph.RecordFileRead(100, 1000, "u", "login", "/usr/bin/cat", "/tmp/aws.key", when)
	_, _ = graph.RecordCreatedFile(100, literalPath, when)

	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(watchlist.Watchlist{}); err != nil {
		t.Fatal(err)
	}

	d := &Daemon{
		store:      store,
		taintGraph: graph,
		watcher:    watchlist.NewManager(""),
		loader:     &fakeLoader{},
	}
	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("applyWatchlist() error: %v", err)
	}

	litEntry, ok := d.watcher.ResolveSinglePath(literalPath)
	if !ok {
		t.Fatal("ResolveSinglePath(literalPath) failed")
	}
	if got := d.resolveInodePath(litEntry.Dev, litEntry.Inode); got != literalPath {
		t.Fatalf("expected literal derived path in inodeCache, got %q", got)
	}

	decoyEntry, ok := d.watcher.ResolveSinglePath(decoyPath)
	if !ok {
		t.Fatal("ResolveSinglePath(decoyPath) failed")
	}
	if got := d.resolveInodePath(decoyEntry.Dev, decoyEntry.Inode); got == decoyPath {
		t.Fatalf("decoy file matched glob expansion of derived file path: %q", got)
	}
}

func TestResolveCreatedFilePathDoesNotFallbackToCwdWhenDFDFails(t *testing.T) {
	pid := uint32(os.Getpid())
	if got := resolveCreatedFilePath(pid, 999999, "relative.txt"); got != "" {
		t.Fatalf("resolveCreatedFilePath with invalid dfd = %q, want empty string", got)
	}

	graph := taint.NewGraph(taint.DefaultClassifier{})
	when := time.Now()
	_, _ = graph.RecordFileRead(pid, 1000, "u", "login", "/usr/bin/cat", "/tmp/secret", when)
	d := &Daemon{taintGraph: graph}
	evt := events.Event{Type: events.FileCreate, PID: pid, FilePath: "relative.txt"}
	if ok := d.recordCreatedFileWithDFD(&evt, 999999, when); ok {
		t.Fatalf("expected recordCreatedFileWithDFD to fail on unresolvable dfd, got path %q", evt.FilePath)
	}
	if len(graph.State().DerivedFiles) != 0 {
		t.Fatalf("expected no derived files recorded on invalid dfd, got %+v", graph.State().DerivedFiles)
	}
}

func TestSyncTaintedProcessNetworkPolicyRestrictsProviderToPort443PublicIPsAndNoGist(t *testing.T) {
	for _, domain := range defaultProviderDomains["github"] {
		if domain == "gist.github.com" {
			t.Fatal("gist.github.com must not be in defaultProviderDomains[github]")
		}
	}

	cache := taint.NewProviderCache(fakeNetIPResolver{
		records: map[string][]netip.Addr{
			"sts.amazonaws.com": {
				netip.MustParseAddr("52.94.236.248"),
				netip.MustParseAddr("127.0.0.1"),
				netip.MustParseAddr("169.254.169.254"),
				netip.MustParseAddr("10.0.0.5"),
			},
		},
	}, map[string][]string{"aws": {"sts.amazonaws.com"}})
	if err := cache.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh() error: %v", err)
	}

	graph := taint.NewGraph(taint.DefaultClassifier{})
	_, _ = graph.RecordFileRead(888, 1000, "u", "login", "/usr/bin/aws", "/home/u/.aws/credentials", time.Now())

	loader := &fakeLoader{}
	d := &Daemon{
		taintGraph:    graph,
		providerCache: cache,
		loader:        loader,
	}
	d.syncTaintedProcessNetworkPolicy(888)

	if len(loader.networkPolicies) != 1 {
		t.Fatalf("networkPolicies = %+v, want exactly 1 public IP policy on port 443", loader.networkPolicies)
	}
	got := loader.networkPolicies[0]
	if got.ip != "52.94.236.248" || got.port != 443 || got.decision != bpf.DecisionAllow {
		t.Fatalf("got policy %+v, want 52.94.236.248:443 allow", got)
	}
}

func TestStrictExecutablePreventsCommSpoofingOnTaintExemptAndLookupRule(t *testing.T) {
	dir := t.TempDir()
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(watchlist.Watchlist{
		Files: []watchlist.WatchlistEntry{{
			Path: "/tmp/bash_history",
			Rules: []watchlist.Rule{{
				Executable: "/bin/bash",
				Decision:   "allow",
				NoTaint:    true,
			}},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	loader := &fakeLoader{}
	d := &Daemon{
		store:      store,
		loader:     loader,
		taintGraph: taint.NewGraph(taint.DefaultClassifier{}),
	}

	// Simulate an attacker with comm="bash" whose display Executable fell back to
	// "/bin/bash" via LookPath, while ResolveExecutableStrict returned "".
	evt := d.processFileEventForExecutable(events.Event{
		Type:       events.FileAccess,
		PID:        3001,
		Comm:       "bash",
		Executable: "/bin/bash",
		FilePath:   "/tmp/bash_history",
		Decision:   "pending",
	}, "", time.Now())

	if !evt.Tainted {
		t.Fatal("expected empty strict executable to fail closed on taint exemption and taint the process")
	}
	if len(loader.filePolicies) != 0 {
		t.Fatalf("expected spoofed comm not to match /bin/bash allow rule, got filePolicies=%+v", loader.filePolicies)
	}
}

func TestExecutableIdentityFallbackUsesKernelDevFromStat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bin")
	if err := os.WriteFile(path, []byte("x"), 0755); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	stat := info.Sys().(*syscall.Stat_t)

	dev, ino, ok := executableIdentityWithManager(nil, path)
	if !ok {
		t.Fatal("executableIdentityWithManager(nil, path) returned ok=false")
	}
	wantDev := watchlist.KernelDevFromStat(uint64(stat.Dev))
	if dev != wantDev || ino != stat.Ino {
		t.Fatalf("got (dev=%d, ino=%d), want (dev=%d, ino=%d)", dev, ino, wantDev, stat.Ino)
	}
}

func TestSetEnforcementPausedUnblocksTaintedProcessesAndResumes(t *testing.T) {
	dir := t.TempDir()
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(watchlist.Watchlist{}); err != nil {
		t.Fatal(err)
	}

	graph := taint.NewGraph(taint.DefaultClassifier{})
	_, _ = graph.RecordFileRead(601, 1000, "u", "login", "/usr/bin/aws", "/home/u/.aws/credentials", time.Now())

	loader := &fakeLoader{}
	d := &Daemon{
		store:      store,
		loader:     loader,
		taintGraph: graph,
		watcher:    watchlist.NewManager(""),
	}
	_ = d.setFilePolicyForPID(601, 1, 99, bpf.DecisionDeny)
	_ = d.setNetworkPolicyForPID(601, 2, "1.2.3.4", 443, bpf.DecisionDeny)

	if err := d.SetEnforcementPaused(true); err != nil {
		t.Fatalf("SetEnforcementPaused(true) error: %v", err)
	}

	if len(loader.enforcementPausedCalls) == 0 || !loader.enforcementPausedCalls[len(loader.enforcementPausedCalls)-1] {
		t.Fatalf("expected loader.SetEnforcementPaused(true), got %v", loader.enforcementPausedCalls)
	}
	if len(loader.removedTainted) != 1 || loader.removedTainted[0] != 601 {
		t.Fatalf("expected tainted pid 601 removed from BPF while paused, got %v", loader.removedTainted)
	}
	if len(loader.deletedFilePolicies) != 1 || loader.deletedFilePolicies[0].tgid != 601 {
		t.Fatalf("expected per-PID file policy cleared while paused, got %+v", loader.deletedFilePolicies)
	}
	if len(loader.removedNetworks) == 0 {
		t.Fatal("expected per-PID network policies cleared while paused")
	}

	if err := d.SetEnforcementPaused(false); err != nil {
		t.Fatalf("SetEnforcementPaused(false) error: %v", err)
	}
	if loader.enforcementPausedCalls[len(loader.enforcementPausedCalls)-1] {
		t.Fatalf("expected loader.SetEnforcementPaused(false), got %v", loader.enforcementPausedCalls)
	}
	if len(loader.taintedPIDs) == 0 || loader.taintedPIDs[len(loader.taintedPIDs)-1] != 601 {
		t.Fatalf("expected tainted pid 601 re-synced to BPF on resume, got %v", loader.taintedPIDs)
	}
}

func TestRefreshResolvedNetworkStateExpiresEphemeralPromptPoliciesWithoutWatchlistChange(t *testing.T) {
	dir := t.TempDir()
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(watchlist.Watchlist{
		Network: []watchlist.WatchlistEntry{{Destination: "198.51.100.10:443"}},
	}); err != nil {
		t.Fatal(err)
	}

	loader := &fakeLoader{}
	d := &Daemon{
		store:   store,
		loader:  loader,
		watcher: watchlist.NewManager(""),
	}
	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("applyWatchlist() error: %v", err)
	}

	pid := uint32(os.Getpid())
	now := time.Now()
	expires := now.Add(10 * time.Second)
	d.applyRule(watchlist.Rule{
		Decision: "allow",
		Expires:  &expires,
	}, events.Event{
		Type:            events.NetworkConnect,
		PID:             pid,
		Executable:      "/usr/bin/curl",
		DestinationIP:   "198.51.100.10",
		DestinationPort: 443,
	})

	// Before expiry (no watchlist change): must NOT clear per-PID network policy.
	if err := d.refreshResolvedNetworkState(now.Add(5 * time.Second)); err != nil {
		t.Fatalf("refreshResolvedNetworkState(before expiry) error: %v", err)
	}
	if len(loader.removedNetworks) != 0 {
		t.Fatalf("expected no cleanup before expiry, got removedNetworks=%v", loader.removedNetworks)
	}

	// After expiry (still NO watchlist change!): must clear expired per-PID BPF policy and not re-apply it.
	beforeCount := len(loader.networkPolicies)
	if err := d.refreshResolvedNetworkState(now.Add(15 * time.Second)); err != nil {
		t.Fatalf("refreshResolvedNetworkState(after expiry) error: %v", err)
	}
	if len(loader.removedNetworks) != 1 || loader.removedNetworks[0] != pid {
		t.Fatalf("removedNetworks = %v, want [%d]", loader.removedNetworks, pid)
	}
	if len(loader.networkPolicies) != beforeCount {
		t.Fatalf("expired ephemeral policy was unexpectedly re-applied: %+v", loader.networkPolicies[beforeCount:])
	}
}

func TestConcurrentApplyWatchlistRefreshAndShutdownRaceFree(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(secret, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(watchlist.Watchlist{
		Files:   []watchlist.WatchlistEntry{{Path: secret}},
		Network: []watchlist.WatchlistEntry{{Destination: "198.51.100.20:443"}},
	}); err != nil {
		t.Fatal(err)
	}

	d := &Daemon{
		store:   store,
		loader:  &fakeLoader{},
		watcher: watchlist.NewManager(""),
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(3)
		go func() {
			defer wg.Done()
			_ = d.applyWatchlist(store.Get())
		}()
		go func() {
			defer wg.Done()
			_ = d.refreshResolvedNetworkState(time.Now())
		}()
		go func() {
			defer wg.Done()
			d.ensureHostnameLookupCache().StoreProcessLookup(123, "example.com", []netip.Addr{netip.MustParseAddr("198.51.100.20")}, time.Now())
		}()
	}
	wg.Wait()
	d.Shutdown()
}

func TestCollectFileWatchResourcesSkipsAllowNoTaintExecutableRules(t *testing.T) {
	wl := watchlist.Watchlist{
		Files: []watchlist.WatchlistEntry{
			{Path: "~/.config/google-chrome/*/Network/Cookies"},
		},
		Executables: []watchlist.WatchlistEntry{
			{
				Path: "/opt/google/chrome/chrome",
				Rules: []watchlist.Rule{
					{Resource: "~/.config/google-chrome/**", Type: "file", Decision: "allow", NoTaint: true},
				},
			},
			{
				Path: "/usr/bin/cat",
				Rules: []watchlist.Rule{
					{Resource: "/tmp/denied.txt", Type: "file", Decision: "deny"},
				},
			},
		},
	}

	got := collectFileWatchResources(wl)
	if len(got) != 2 {
		t.Fatalf("collectFileWatchResources() = %v, want 2 entries", got)
	}
	if got[0] != "~/.config/google-chrome/*/Network/Cookies" || got[1] != "/tmp/denied.txt" {
		t.Fatalf("collectFileWatchResources() = %v, unexpected entries", got)
	}
}

func TestRecordFileReadTaintClearsKernelTaintOnExemptRead(t *testing.T) {
	dir := t.TempDir()
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(watchlist.Watchlist{
		Files: []watchlist.WatchlistEntry{{Path: "/tmp/cookies.sqlite"}},
		Executables: []watchlist.WatchlistEntry{{
			Path: "/snap/firefox/*/usr/lib/firefox/firefox",
			Rules: []watchlist.Rule{{
				Resource: "/tmp/cookies.sqlite",
				Type:     "file",
				Decision: "allow",
				NoTaint:  true,
			}},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	loader := &fakeLoader{}
	d := &Daemon{
		store:      store,
		loader:     loader,
		taintGraph: taint.NewGraph(taint.DefaultClassifier{}),
	}

	evt := events.Event{
		Type:       events.FileAccess,
		PID:        4242,
		Executable: "/snap/firefox/1234/usr/lib/firefox/firefox",
		FilePath:   "/tmp/cookies.sqlite",
		Decision:   "allowed",
	}
	if d.recordFileReadTaintForExecutable(&evt, evt.Executable, time.Now()) {
		t.Fatal("expected exempt read not to taint")
	}
	if len(loader.removedTainted) != 1 || loader.removedTainted[0] != 4242 {
		t.Fatalf("removedTainted = %v, want [4242]", loader.removedTainted)
	}
}

func TestApplyWatchlistReusesCachedDNSAndSkipsRecentlyFailedHosts(t *testing.T) {
	dir := t.TempDir()
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}
	if err := store.Save(watchlist.Watchlist{
		Network: []watchlist.WatchlistEntry{
			{Destination: "github.com:443"},
			{Destination: "dead.example.invalid:443"},
		},
	}); err != nil {
		t.Fatalf("Save() error: %v", err)
	}

	resolver := &countingNetIPResolver{
		records: map[string][]netip.Addr{
			"github.com": {netip.MustParseAddr("140.82.114.4")},
		},
	}
	d := &Daemon{
		store:           store,
		loader:          &fakeLoader{},
		dnsResolver:     resolver,
		hostnameLookups: newHostnameLookupCache(5 * time.Minute),
	}

	// First applyWatchlist resolves uncached hosts.
	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("first applyWatchlist() error: %v", err)
	}
	initialGithub := resolver.LookupCount("github.com")
	initialDead := resolver.LookupCount("dead.example.invalid")
	if initialGithub == 0 || initialDead == 0 {
		t.Fatalf("expected initial DNS lookups, got github=%d dead=%d", initialGithub, initialDead)
	}

	// Subsequent applyWatchlist (e.g. rule edit / allow future) should reuse cached and recently failed entries.
	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("second applyWatchlist() error: %v", err)
	}
	if got := resolver.LookupCount("github.com"); got != initialGithub {
		t.Fatalf("second applyWatchlist() performed extra DNS lookup for cached host: got %d, want %d", got, initialGithub)
	}
	if got := resolver.LookupCount("dead.example.invalid"); got != initialDead {
		t.Fatalf("second applyWatchlist() performed extra DNS lookup for recently failed host: got %d, want %d", got, initialDead)
	}

	// Periodic refreshResolvedNetworkState still forces fresh DNS resolution.
	if err := d.refreshResolvedNetworkState(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("refreshResolvedNetworkState() error: %v", err)
	}
	if got := resolver.LookupCount("github.com"); got <= initialGithub {
		t.Fatalf("refreshResolvedNetworkState() did not refresh cached host: got %d, want > %d", got, initialGithub)
	}
	if got := resolver.LookupCount("dead.example.invalid"); got <= initialDead {
		t.Fatalf("refreshResolvedNetworkState() did not retry failed host: got %d, want > %d", got, initialDead)
	}
}

func TestApplyWatchlistResolvesMultipleUncachedHostsConcurrently(t *testing.T) {
	dir := t.TempDir()
	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error: %v", err)
	}

	hosts := []string{
		"a.example.test", "b.example.test", "c.example.test", "d.example.test",
		"e.example.test", "f.example.test", "g.example.test", "h.example.test",
	}
	entries := make([]watchlist.WatchlistEntry, 0, len(hosts))
	for _, h := range hosts {
		entries = append(entries, watchlist.WatchlistEntry{Destination: h + ":443"})
	}
	if err := store.Save(watchlist.Watchlist{Network: entries}); err != nil {
		t.Fatalf("Save() error: %v", err)
	}

	d := &Daemon{
		store:  store,
		loader: &fakeLoader{},
		dnsResolver: fakeNetIPResolverFunc(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			time.Sleep(40 * time.Millisecond)
			return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
		}),
		hostnameLookups: newHostnameLookupCache(5 * time.Minute),
	}

	start := time.Now()
	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("applyWatchlist() error: %v", err)
	}
	elapsed := time.Since(start)
	// Sequential would take at least 8 * 2 * 40ms = 640ms; concurrent should finish well under 350ms.
	if elapsed > 400*time.Millisecond {
		t.Fatalf("applyWatchlist() took %v for 8 hosts, expected concurrent DNS resolution", elapsed)
	}
}

func TestApplyWatchlistIncrementalFastFilePatterns(t *testing.T) {
	dir := t.TempDir()
	fileA := filepath.Join(dir, "a.secret")
	fileB := filepath.Join(dir, "b.secret")
	fileC := filepath.Join(dir, "c.other")
	if err := os.WriteFile(fileA, []byte("a"), 0600); err != nil {
		t.Fatal(err)
	}

	store, err := watchlist.NewStore(filepath.Join(dir, "watchlist.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	pattern := filepath.Join(dir, "*.secret")
	if err := store.Save(watchlist.Watchlist{
		Files: []watchlist.WatchlistEntry{{Path: pattern}},
	}); err != nil {
		t.Fatal(err)
	}

	loader := &fakeLoader{}
	d := &Daemon{
		store:      store,
		watcher:    watchlist.NewManager(""),
		loader:     loader,
		inodeCache: make(map[inodeCacheKey]string),
	}

	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("first applyWatchlist() error: %v", err)
	}
	if got := d.resolveInodePathFromPath(t, fileA); got != fileA {
		t.Fatalf("expected fileA in inodeCache, got %q", got)
	}

	// Create fileB matching existing glob and fileC for a new entry.
	if err := os.WriteFile(fileB, []byte("b"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fileC, []byte("c"), 0600); err != nil {
		t.Fatal(err)
	}

	// Adding a new entry should resolve fileC incrementally without re-walking existing glob pattern.
	if _, err := store.AddEntry("files", watchlist.WatchlistEntry{Path: fileC}); err != nil {
		t.Fatal(err)
	}
	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("incremental applyWatchlist() error: %v", err)
	}
	if got := d.resolveInodePathFromPath(t, fileA); got != fileA {
		t.Fatalf("expected fileA to remain in inodeCache, got %q", got)
	}
	if got := d.resolveInodePathFromPath(t, fileC); got != fileC {
		t.Fatalf("expected newly added fileC in inodeCache, got %q", got)
	}

	// Full reload (loadWatchlist) walks all patterns and picks up fileB.
	if err := d.loadWatchlist(); err != nil {
		t.Fatalf("loadWatchlist() error: %v", err)
	}
	if got := d.resolveInodePathFromPath(t, fileB); got != fileB {
		t.Fatalf("expected fileB in inodeCache after full loadWatchlist, got %q", got)
	}
}

func TestHostnameLookupCacheContainsHostAddrAndSingleAddrNormalize(t *testing.T) {
	now := time.Unix(1710000000, 0).UTC()
	cache := newHostnameLookupCache(time.Minute)
	ip1 := netip.MustParseAddr("140.82.113.3")
	ip2 := netip.MustParseAddr("140.82.113.4")

	cache.StoreLookup(0, "github.com", []netip.Addr{ip1}, now)
	cache.StoreDisplayLookup("github.com", []netip.Addr{ip2}, now)

	if !cache.ContainsHostAddr("github.com", ip1, now.Add(time.Second)) {
		t.Fatal("expected ContainsHostAddr to match trusted IP")
	}
	if !cache.ContainsHostAddr("github.com", ip2, now.Add(time.Second)) {
		t.Fatal("expected ContainsHostAddr to match display IP")
	}
	if cache.ContainsHostAddr("github.com", ip1, now.Add(2*time.Minute)) {
		t.Fatal("expected ContainsHostAddr to reject expired IP")
	}
}

func TestHandleProcessExitSkipsProcCheckForUntrackedPID(t *testing.T) {
	called := false
	d := &Daemon{
		taintGraph: taint.NewGraph(taint.DefaultClassifier{}),
		processHasSurvivingThreads: func(uint32) bool {
			called = true
			return false
		},
	}

	d.handleProcessExit(99999, 99999, time.Unix(1710000000, 0).UTC())
	if called {
		t.Fatal("expected handleProcessExit to skip /proc surviving-thread check for untracked PID")
	}
}

func TestRecordExecTaintSkipsParentLookupWhenUntainted(t *testing.T) {
	called := false
	d := &Daemon{
		taintGraph: taint.NewGraph(taint.DefaultClassifier{}),
		parentPIDLookup: func(uint32) (uint32, error) {
			called = true
			return 1, nil
		},
	}

	if d.recordExecTaint(12345, "/usr/bin/true", time.Unix(1710000000, 0).UTC()) {
		t.Fatal("expected recordExecTaint to return false when no process is tainted")
	}
	if called {
		t.Fatal("expected recordExecTaint to skip parentPIDLookup when taintGraph has no live processes")
	}
}

func TestPruneMissingDerivedFilesRemovesDeletedDerivedFile(t *testing.T) {
	dir := t.TempDir()
	derived := filepath.Join(dir, "derived.tmp")
	if err := os.WriteFile(derived, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}

	graph := taint.NewGraph(taint.DefaultClassifier{})
	now := time.Unix(1710000000, 0).UTC()
	if _, ok := graph.RecordFileRead(500, 1000, "victor", "login", "/usr/bin/cat", "/home/victor/.aws/credentials", now); !ok {
		t.Fatal("expected seed file read to taint pid 500")
	}
	if _, ok := graph.RecordCreatedFile(500, derived, now); !ok {
		t.Fatal("expected derived file to be recorded")
	}

	loader := &fakeLoader{}
	entry, ok := watchlist.NewManager("").ResolveSinglePath(derived)
	if !ok {
		t.Fatal("expected ResolveSinglePath(derived)")
	}
	key := newInodeCacheKey(entry.Dev, entry.Inode)
	d := &Daemon{
		loader:           loader,
		taintGraph:       graph,
		inodeCache:       map[inodeCacheKey]string{key: derived},
		fastInodes:       map[inodeCacheKey]string{key: derived},
		backgroundInodes: map[inodeCacheKey]string{},
	}

	if err := os.Remove(derived); err != nil {
		t.Fatal(err)
	}

	d.pruneMissingDerivedFiles()

	if _, exists := d.taintGraph.State().DerivedFiles[derived]; exists {
		t.Fatal("expected deleted derived file to be pruned from taintGraph")
	}
	if _, exists := d.inodeCache[key]; exists {
		t.Fatal("expected deleted derived file to be removed from inodeCache")
	}
}
