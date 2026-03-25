package daemon

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/victortrac/auditor/internal/bpf"
	"github.com/victortrac/auditor/internal/config"
	"github.com/victortrac/auditor/internal/events"
	"github.com/victortrac/auditor/internal/taint"
	"github.com/victortrac/auditor/internal/watchlist"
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
	added            []inodeCacheKey
	removed          []inodeCacheKey
	filePolicies     []fakeFilePolicy
	deletedPolicies  []uint64
	taintedPIDs      []uint32
	removedTainted   []uint32
	removeTaintedErr error
	networkPolicies  []fakeNetworkPolicy
	removedNetworks  []uint32
	networkWatchlist []fakeWatchedNetwork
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

type fakeWatchedNetwork struct {
	family uint16
	ip     string
	port   uint16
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

func TestApplyWatchlistProgramsNetworkWatchlistEntries(t *testing.T) {
	loader := &fakeLoader{}
	d := &Daemon{
		loader:      loader,
		dnsResolver: fakeNetIPResolver{records: map[string][]netip.Addr{"platform.openai.com": {netip.MustParseAddr("104.18.33.45")}}},
	}

	if err := d.applyWatchlist(watchlist.Watchlist{Network: []watchlist.WatchlistEntry{{Destination: "platform.openai.com:443"}}}); err != nil {
		t.Fatalf("applyWatchlist() error: %v", err)
	}

	if len(loader.networkWatchlist) != 1 {
		t.Fatalf("expected 1 network watchlist entry, got %d", len(loader.networkWatchlist))
	}
	got := loader.networkWatchlist[0]
	if got.ip != "104.18.33.45" || got.port != 443 || got.family != 2 {
		t.Fatalf("unexpected watched network entry: %+v", got)
	}
}

func TestApplyWatchlistProgramsStoredNetworkPolicyDestinationsIntoWatchlist(t *testing.T) {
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
	d := &Daemon{
		store:       store,
		loader:      loader,
		dnsResolver: fakeNetIPResolver{records: map[string][]netip.Addr{"platform.openai.com": {netip.MustParseAddr("104.18.33.45")}}},
	}

	if err := d.applyWatchlist(store.Get()); err != nil {
		t.Fatalf("applyWatchlist() error: %v", err)
	}

	if len(loader.networkWatchlist) != 1 {
		t.Fatalf("expected 1 network watchlist entry, got %d", len(loader.networkWatchlist))
	}
	got := loader.networkWatchlist[0]
	if got.ip != "104.18.33.45" || got.port != 443 || got.family != 2 {
		t.Fatalf("unexpected watched network entry: %+v", got)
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
