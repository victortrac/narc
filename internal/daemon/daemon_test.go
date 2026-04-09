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
	added                   []inodeCacheKey
	removed                 []inodeCacheKey
	filePolicies            []fakeFilePolicy
	deletedPolicies         []uint64
	taintedPIDs             []uint32
	removedTainted          []uint32
	removeTaintedErr        error
	networkPolicies         []fakeNetworkPolicy
	removedNetworks         []uint32
	executableNetPolicies   []fakeExecutableNetworkPolicy
	networkWatchlist        []fakeWatchedNetwork
	hostnameWatchTemplates  []fakeHostnameWatchTemplate
	hostnameWatchPorts      []fakeHostnameWatchPorts
	hostnamePolicyTemplates []fakeHostnamePolicyTemplate
	hostnamePortPolicies    []fakeHostnamePortPolicyTemplate
}

type fakeFilePolicy struct {
	pidTgid  uint64
	dev      uint32
	inode    uint64
	decision uint8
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

type fakeHostnameWatchTemplate struct {
	host string
	port uint16
}

type fakeHostnameWatchPorts struct {
	host  string
	ports []uint16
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
	f.added = append(f.added, newInodeCacheKey(dev, inode))
	return nil
}

func (f *fakeLoader) RemoveSensitiveInode(dev uint32, inode uint64) error {
	f.removed = append(f.removed, newInodeCacheKey(dev, inode))
	return nil
}

func (f *fakeLoader) SetPolicy(pidTgid uint64, dev uint32, inode uint64, decision uint8) error {
	f.filePolicies = append(f.filePolicies, fakeFilePolicy{
		pidTgid:  pidTgid,
		dev:      dev,
		inode:    inode,
		decision: decision,
	})
	return nil
}
func (f *fakeLoader) SetNetworkPolicy(tgid uint32, family uint16, ip string, port uint16, decision uint8) error {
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
	f.taintedPIDs = append(f.taintedPIDs, tgid)
	return nil
}
func (f *fakeLoader) RemoveTaintedProcess(tgid uint32) error {
	f.removedTainted = append(f.removedTainted, tgid)
	return f.removeTaintedErr
}
func (f *fakeLoader) DeletePoliciesForPID(pidTgid uint64) error {
	f.deletedPolicies = append(f.deletedPolicies, pidTgid)
	return nil
}
func (f *fakeLoader) DeleteNetworkPoliciesForPID(tgid uint32) error {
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
func (f *fakeLoader) SetHostnameWatch(host string, port uint16) error {
	f.hostnameWatchTemplates = append(f.hostnameWatchTemplates, fakeHostnameWatchTemplate{
		host: host,
		port: port,
	})
	return nil
}
func (f *fakeLoader) DeleteHostnameWatch(host string, port uint16) error {
	var kept []fakeHostnameWatchTemplate
	for _, entry := range f.hostnameWatchTemplates {
		if entry.host == host && entry.port == port {
			continue
		}
		kept = append(kept, entry)
	}
	f.hostnameWatchTemplates = kept
	return nil
}
func (f *fakeLoader) SetHostnameWatchPorts(host string, ports []uint16) error {
	copied := append([]uint16(nil), ports...)
	f.hostnameWatchPorts = append(f.hostnameWatchPorts, fakeHostnameWatchPorts{
		host:  host,
		ports: copied,
	})
	return nil
}
func (f *fakeLoader) DeleteHostnameWatchPorts(host string) error {
	var kept []fakeHostnameWatchPorts
	for _, entry := range f.hostnameWatchPorts {
		if entry.host == host {
			continue
		}
		kept = append(kept, entry)
	}
	f.hostnameWatchPorts = kept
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
func (f *fakeLoader) EventReader() (*ringbuf.Reader, error)       { return nil, nil }
func (f *fakeLoader) CreateEventReader() (*ringbuf.Reader, error) { return nil, nil }
func (f *fakeLoader) DNSLookupEventReader() (*ringbuf.Reader, error) {
	return nil, nil
}
func (f *fakeLoader) NetworkEventReader() (*ringbuf.Reader, error) { return nil, nil }
func (f *fakeLoader) ExecEventReader() (*ringbuf.Reader, error)    { return nil, nil }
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

func TestApplyWatchlistProgramsHostnameWatchTemplates(t *testing.T) {
	loader := &fakeLoader{}
	d := &Daemon{
		loader:      loader,
		dnsResolver: fakeNetIPResolver{records: map[string][]netip.Addr{"github.com": {netip.MustParseAddr("140.82.113.3")}}},
	}

	if err := d.applyWatchlist(watchlist.Watchlist{Network: []watchlist.WatchlistEntry{{Destination: "github.com:443"}}}); err != nil {
		t.Fatalf("applyWatchlist() error: %v", err)
	}

	field := reflect.ValueOf(loader).Elem().FieldByName("hostnameWatchTemplates")
	if !field.IsValid() {
		t.Fatal("expected fakeLoader to expose hostnameWatchTemplates")
	}
	if field.Len() != 1 {
		t.Fatalf("expected 1 hostname watch template, got %d", field.Len())
	}
	entry := field.Index(0)
	host := entry.FieldByName("host")
	port := entry.FieldByName("port")
	if !host.IsValid() || !port.IsValid() {
		t.Fatal("expected hostname watch template to expose host and port")
	}
	if host.String() != "github.com" || uint16(port.Uint()) != 443 {
		t.Fatalf("unexpected hostname watch template: host=%q port=%d", host.String(), uint16(port.Uint()))
	}
}

func TestApplyWatchlistProgramsHostnameWatchPortTemplates(t *testing.T) {
	loader := &fakeLoader{}
	d := &Daemon{
		loader:      loader,
		dnsResolver: fakeNetIPResolver{records: map[string][]netip.Addr{"github.com": {netip.MustParseAddr("140.82.113.3")}}},
	}

	if err := d.applyWatchlist(watchlist.Watchlist{Network: []watchlist.WatchlistEntry{{Destination: "github.com:443"}}}); err != nil {
		t.Fatalf("applyWatchlist() error: %v", err)
	}

	if len(loader.hostnameWatchPorts) != 1 {
		t.Fatalf("expected 1 hostname watch port template, got %d", len(loader.hostnameWatchPorts))
	}
	got := loader.hostnameWatchPorts[0]
	if got.host != "github.com" {
		t.Fatalf("hostname watch port template host = %q, want %q", got.host, "github.com")
	}
	if len(got.ports) != 1 || got.ports[0] != 443 {
		t.Fatalf("hostname watch port template ports = %v, want [443]", got.ports)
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

	if len(loader.hostnameWatchTemplates) != 0 {
		t.Fatalf("expected 0 global hostname watch templates, got %d", len(loader.hostnameWatchTemplates))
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

	type rotatingResolver struct{ calls int }
	var resolver rotatingResolver
	d := &Daemon{
		store:  store,
		loader: &fakeLoader{},
		dnsResolver: fakeNetIPResolverFunc(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			resolver.calls++
			if resolver.calls == 1 {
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
		networkWatchCache:        make(map[networkWatchCacheKey]struct{}),
		networkWatchHosts:        make(map[string]map[uint16]struct{}),
		hostnameWatchCache:       make(map[hostnameTemplateCacheKey]struct{}),
		hostnamePolicyCache:      make(map[hostnamePolicyTemplateCacheKey]uint8),
		executableNetCache:       make(map[executableNetworkPolicyCacheKey]uint8),
		resolvedNetworkRefreshCh: make(chan struct{}, 1),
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
		networkWatchCache:        make(map[networkWatchCacheKey]struct{}),
		networkWatchHosts:        make(map[string]map[uint16]struct{}),
		hostnameWatchCache:       make(map[hostnameTemplateCacheKey]struct{}),
		hostnameWatchPortsCache:  make(map[string][]uint16),
		hostnamePolicyCache:      make(map[hostnamePolicyTemplateCacheKey]uint8),
		hostnamePortPolicyCache:  make(map[hostnamePolicyPortsCacheKey][]bpf.HostPortDecision),
		executableNetCache:       make(map[executableNetworkPolicyCacheKey]uint8),
		resolvedNetworkRefreshCh: make(chan struct{}, 1),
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
		networkWatchCache:        make(map[networkWatchCacheKey]struct{}),
		networkWatchHosts:        make(map[string]map[uint16]struct{}),
		hostnameWatchCache:       make(map[hostnameTemplateCacheKey]struct{}),
		hostnameWatchPortsCache:  make(map[string][]uint16),
		hostnamePolicyCache:      make(map[hostnamePolicyTemplateCacheKey]uint8),
		hostnamePortPolicyCache:  make(map[hostnamePolicyPortsCacheKey][]bpf.HostPortDecision),
		executableNetCache:       make(map[executableNetworkPolicyCacheKey]uint8),
		resolvedNetworkRefreshCh: make(chan struct{}, 1),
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
		networkWatchCache:        make(map[networkWatchCacheKey]struct{}),
		networkWatchHosts:        make(map[string]map[uint16]struct{}),
		hostnameWatchCache:       make(map[hostnameTemplateCacheKey]struct{}),
		hostnamePolicyCache:      make(map[hostnamePolicyTemplateCacheKey]uint8),
		executableNetCache:       make(map[executableNetworkPolicyCacheKey]uint8),
		resolvedNetworkRefreshCh: make(chan struct{}, 1),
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
		resolvedNetworkRefreshCh:       make(chan struct{}, 1),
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

	pidTgid := uint64(101)<<32 | uint64(202)
	d.prepopulateFilePoliciesForExecutable(pidTgid, "/usr/bin/cat", wl)

	if len(loader.filePolicies) != 1 {
		t.Fatalf("SetPolicy() calls = %d, want 1", len(loader.filePolicies))
	}
	if loader.filePolicies[0].pidTgid != pidTgid {
		t.Fatalf("SetPolicy() pidTgid = %d, want %d", loader.filePolicies[0].pidTgid, pidTgid)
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
	if got.ip != "3.5.140.1" || got.port != 0 || got.decision != bpf.DecisionAllow {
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
	if got.tgid != 200 || got.ip != "3.5.140.1" || got.port != 0 || got.decision != bpf.DecisionAllow {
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
	if event.DestinationHost != "github.com" {
		t.Fatalf("DestinationHost = %q, want %q", event.DestinationHost, "github.com")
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
		loader:     loader,
		taintGraph: taint.NewGraph(taint.DefaultClassifier{}),
	}

	d.handleProcessExit(900, 900, time.Unix(1710000010, 0).UTC())

	if len(loader.deletedPolicies) != 1 || loader.deletedPolicies[0] != uint64(900)<<32|900 {
		t.Fatalf("deletedPolicies = %v, want [%d]", loader.deletedPolicies, uint64(900)<<32|900)
	}
	if len(loader.removedNetworks) != 1 || loader.removedNetworks[0] != 900 {
		t.Fatalf("removedNetworks = %v, want [900]", loader.removedNetworks)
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
	}

	d.handleProcessExit(700, 701, time.Unix(1710000010, 0).UTC())

	if len(loader.deletedPolicies) != 1 || loader.deletedPolicies[0] != uint64(700)<<32|701 {
		t.Fatalf("deletedPolicies = %v, want [%d]", loader.deletedPolicies, uint64(700)<<32|701)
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
		loader:     loader,
		taintGraph: graph,
	}

	d.handleProcessExit(700, 700, time.Unix(1710000010, 0).UTC())

	if len(loader.deletedPolicies) != 1 || loader.deletedPolicies[0] != uint64(700)<<32|700 {
		t.Fatalf("deletedPolicies = %v, want [%d]", loader.deletedPolicies, uint64(700)<<32|700)
	}
	if len(loader.removedNetworks) != 1 || loader.removedNetworks[0] != 700 {
		t.Fatalf("removedNetworks = %v, want [700]", loader.removedNetworks)
	}
	if len(loader.removedTainted) != 1 || loader.removedTainted[0] != 700 {
		t.Fatalf("removedTainted = %v, want [700]", loader.removedTainted)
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
		loader:     loader,
		taintGraph: graph,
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
	if len(loader.removedTainted) != 1 || loader.removedTainted[0] != 700 {
		t.Fatalf("removedTainted = %v, want [700]", loader.removedTainted)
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
	records map[string][]netip.Addr
	counts  map[string]int
}

func (r *countingNetIPResolver) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	if r.counts == nil {
		r.counts = make(map[string]int)
	}
	r.counts[host]++
	return r.records[host], nil
}

func (r *countingNetIPResolver) LookupCount(host string) int {
	if r == nil || r.counts == nil {
		return 0
	}
	return r.counts[host]
}

type fakeNetIPResolverFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)

func (f fakeNetIPResolverFunc) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return f(ctx, network, host)
}
