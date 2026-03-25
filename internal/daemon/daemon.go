package daemon

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/victortrac/auditor/internal/api"
	"github.com/victortrac/auditor/internal/auth"
	"github.com/victortrac/auditor/internal/bpf"
	"github.com/victortrac/auditor/internal/config"
	"github.com/victortrac/auditor/internal/events"
	"github.com/victortrac/auditor/internal/procutil"
	"github.com/victortrac/auditor/internal/review"
	"github.com/victortrac/auditor/internal/taint"
	"github.com/victortrac/auditor/internal/userctx"
	"github.com/victortrac/auditor/internal/watchlist"
)

// nativeEndian holds the machine's native byte order, detected at init time.
var nativeEndian binary.ByteOrder

func init() {
	buf := [2]byte{}
	*(*uint16)(unsafe.Pointer(&buf[0])) = 0x0102
	if buf[0] == 0x01 {
		nativeEndian = binary.BigEndian
	} else {
		nativeEndian = binary.LittleEndian
	}
}

// Options holds configuration for creating a Daemon.
type Options struct {
	ConfigDir string
	NoBPF     bool
}

type inodeCacheKey struct {
	dev   uint32
	inode uint64
}

type eventLoader interface {
	AddSensitiveInode(dev uint32, inode uint64) error
	RemoveSensitiveInode(dev uint32, inode uint64) error
	SetPolicy(pidTgid uint64, dev uint32, inode uint64, decision uint8) error
	SetNetworkPolicy(tgid uint32, family uint16, ip string, port uint16, decision uint8) error
	SetNetworkWatch(family uint16, ip string, port uint16) error
	DeleteNetworkWatch(family uint16, ip string, port uint16) error
	AddTaintedProcess(tgid uint32) error
	RemoveTaintedProcess(tgid uint32) error
	DeletePoliciesForPID(pidTgid uint64) error
	DeleteNetworkPoliciesForPID(tgid uint32) error
	EventReader() (*ringbuf.Reader, error)
	CreateEventReader() (*ringbuf.Reader, error)
	DNSLookupEventReader() (*ringbuf.Reader, error)
	NetworkEventReader() (*ringbuf.Reader, error)
	ExecEventReader() (*ringbuf.Reader, error)
	ExitEventReader() (*ringbuf.Reader, error)
	Close() error
}

func newInodeCacheKey(dev uint32, inode uint64) inodeCacheKey {
	return inodeCacheKey{dev: dev, inode: inode}
}

// Daemon wires all components together.
type Daemon struct {
	config                   config.Config
	configDir                string
	token                    string
	store                    *watchlist.Store
	silenceStore             *review.Store
	processor                *events.Processor
	watcher                  *watchlist.Manager
	loader                   eventLoader
	server                   *api.Server
	notifier                 promptNotifier
	cancel                   context.CancelFunc
	taintStore               *taint.Store
	taintGraph               *taint.Graph
	providerCache            *taint.ProviderCache
	dnsResolver              taint.NetIPResolver
	hostnameLookups          *hostnameLookupCache
	providerRefresh          func(context.Context) error
	providerRefreshInterval  time.Duration
	watchlistRefreshInterval time.Duration
	parentPIDLookup          func(uint32) (uint32, error)
	// (dev,inode) -> path, protected by inodeMu
	inodeMu           sync.RWMutex
	inodeCache        map[inodeCacheKey]string
	networkWatchMu    sync.RWMutex
	networkWatchCache map[networkWatchCacheKey]struct{}
	networkWatchHosts map[string]map[uint16]struct{}
}

type networkWatchCacheKey struct {
	family uint16
	ip     string
	port   uint16
}

var defaultProviderDomains = map[string][]string{
	"aws": {
		"sts.amazonaws.com",
		"iam.amazonaws.com",
		"secretsmanager.us-east-1.amazonaws.com",
		"ssm.us-east-1.amazonaws.com",
	},
	"gcp": {
		"secretmanager.googleapis.com",
		"iamcredentials.googleapis.com",
		"storage.googleapis.com",
	},
	"azure": {
		"management.azure.com",
		"login.microsoftonline.com",
	},
}

// New creates a new Daemon with the given options.
func New(opts Options) (*Daemon, error) {
	configDir := opts.ConfigDir
	if configDir == "" {
		configDir = filepath.Join(userctx.RealHomeDir(), ".config", "auditor")
	}

	if err := userctx.EnsureDirOwned(configDir, 0755); err != nil {
		return nil, fmt.Errorf("creating config dir: %w", err)
	}

	cfg, err := config.Load(configDir)
	if err != nil {
		return nil, fmt.Errorf("loading config: %w", err)
	}

	token, err := auth.EnsureToken(configDir)
	if err != nil {
		return nil, fmt.Errorf("ensuring token: %w", err)
	}

	store, err := watchlist.NewStore(config.WatchlistPath(configDir))
	if err != nil {
		return nil, fmt.Errorf("creating watchlist store: %w", err)
	}
	silenceStore, err := review.NewStore(filepath.Join(configDir, "event-silences.json"))
	if err != nil {
		return nil, fmt.Errorf("creating event silence store: %w", err)
	}

	taintStore, err := taint.NewStore(config.TaintStatePath(configDir))
	if err != nil {
		return nil, fmt.Errorf("creating taint store: %w", err)
	}
	taintState, err := restoreRuntimeTaintState(taintStore, time.Now())
	if err != nil {
		return nil, fmt.Errorf("loading taint state: %w", err)
	}

	eventCh := make(chan events.Event, 256)
	proc := events.NewProcessor(eventCh, time.Second, 10000)
	resolver := taint.NewTrustedResolver(cfg.TrustedDNSServers)

	inodeCache := make(map[inodeCacheKey]string)

	d := &Daemon{
		config:                   cfg,
		configDir:                configDir,
		token:                    token,
		store:                    store,
		silenceStore:             silenceStore,
		taintStore:               taintStore,
		processor:                proc,
		watcher:                  watchlist.NewManager(userctx.RealHomeDir()),
		taintGraph:               taint.NewGraphWithState(taint.DefaultClassifier{}, taintState),
		providerCache:            taint.NewProviderCache(resolver, defaultProviderDomains),
		dnsResolver:              resolver,
		hostnameLookups:          newHostnameLookupCache(5 * time.Minute),
		providerRefresh:          nil,
		providerRefreshInterval:  15 * time.Minute,
		watchlistRefreshInterval: 15 * time.Second,
		parentPIDLookup:          readParentPID,
		inodeCache:               inodeCache,
		networkWatchCache:        make(map[networkWatchCacheKey]struct{}),
		networkWatchHosts:        make(map[string]map[uint16]struct{}),
	}
	if d.providerCache != nil {
		d.providerRefresh = d.providerCache.Refresh
	}

	d.server = api.NewServer(store, silenceStore, proc, token, cfg.Port, configDir, d.applyRule, d.applyWatchlist, d.taintSnapshot, nil)
	d.notifier = newDesktopNotifier(d.server.AcknowledgeDeniedEvent, d.server.SilenceDeniedEvent, d.server.AllowDeniedEvent, openBrowserURL, func() string {
		return fmt.Sprintf("http://127.0.0.1:%d#token=%s&route=settings-policies", d.config.Port, d.token)
	})

	return d, nil
}

func restoreRuntimeTaintState(store *taint.Store, now time.Time) (taint.State, error) {
	bootID, err := currentBootID()
	if err != nil {
		return taint.State{}, fmt.Errorf("reading boot id: %w", err)
	}

	state, err := store.RestoreForBoot(bootID)
	if err != nil {
		return taint.State{}, err
	}

	graph := taint.NewGraphWithState(taint.DefaultClassifier{}, state)
	pruned := false
	for pid := range state.LiveProcesses {
		if processExists(pid) {
			continue
		}
		if graph.RemoveProcess(pid, now) {
			pruned = true
		}
	}
	if !pruned {
		return state, nil
	}

	state = graph.State()
	if err := store.Save(state); err != nil {
		return taint.State{}, err
	}
	return state, nil
}

func currentBootID() (string, error) {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func processExists(pid uint32) bool {
	if pid == 0 {
		return false
	}
	_, err := os.Stat(fmt.Sprintf("/proc/%d", pid))
	return err == nil
}

// Run starts the daemon, optionally loading BPF, and starts the API server.
// It blocks until the server exits.
func Run(ctx context.Context, d *Daemon, noBPF bool) error {
	runCtx, cancel := context.WithCancel(ctx)
	d.cancel = cancel

	log.Printf("auditor config dir: %s", d.configDir)

	if !noBPF {
		bpfLoadStart := time.Now()
		loader, err := bpf.Load()
		if err != nil {
			return fmt.Errorf("loading BPF: %w", err)
		}
		log.Printf("bpf.Load completed in %s", time.Since(bpfLoadStart))
		d.loader = loader

		d.syncAllTaintedProcesses()

		go d.readFileEvents(runCtx)
		go d.readCreateEvents(runCtx)
		go d.readDNSLookupEvents(runCtx)
		go d.readNetworkEvents(runCtx)
		go d.readExecEvents(runCtx)
		go d.readExitEvents(runCtx)
		go d.forwardPrompts(runCtx)
		go d.refreshProviderCache(runCtx)
	}
	if err := d.loadWatchlist(); err != nil {
		log.Printf("warning: loading watchlist: %v", err)
	}
	go d.refreshWatchlistLoop(runCtx)

	log.Printf("auditor daemon starting on %s", auth.BootstrapURL(d.config.Port, d.token))
	return d.server.Start(runCtx)
}

// Shutdown cancels the context and closes the BPF loader if loaded.
func (d *Daemon) Shutdown() {
	if d.cancel != nil {
		d.cancel()
	}
	if d.loader != nil {
		d.loader.Close()
		d.loader = nil
	}
	if d.notifier != nil {
		d.notifier.Close()
		d.notifier = nil
	}
}

// DashboardURL returns the authenticated URL for the web UI.
func (d *Daemon) DashboardURL() string {
	return auth.BootstrapURL(d.config.Port, d.token)
}

// Processor returns the event processor for external consumers (e.g., system tray).
func (d *Daemon) Processor() *events.Processor {
	return d.processor
}

// loadWatchlist loads the watchlist from the store and applies it to the daemon.
func (d *Daemon) loadWatchlist() error {
	loadWatchlistStart := time.Now()
	wl := d.store.Get()
	log.Printf("store.Get completed in %s", time.Since(loadWatchlistStart))

	applyWatchlistStart := time.Now()
	err := d.applyWatchlist(wl)
	log.Printf("applyWatchlist completed in %s", time.Since(applyWatchlistStart))
	return err
}

func (d *Daemon) refreshWatchlistLoop(ctx context.Context) {
	if d.watchlistRefreshInterval <= 0 {
		return
	}

	ticker := time.NewTicker(d.watchlistRefreshInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := d.loadWatchlist(); err != nil {
				log.Printf("warning: refreshing watchlist: %v", err)
			}
		}
	}
}

// applyWatchlist resolves the watchlist, updates the BPF sensitive inode map,
// and replaces the daemon's inode cache with the new snapshot.
func (d *Daemon) applyWatchlist(wl watchlist.Watchlist) error {
	if d.watcher == nil {
		d.watcher = watchlist.NewManager(userctx.RealHomeDir())
	}

	resolvePersistedStart := time.Now()
	entries, err := d.watcher.ResolveGlobs(wl.FilePaths())
	if err != nil {
		return fmt.Errorf("resolving globs: %w", err)
	}
	log.Printf("watcher.ResolveGlobs for persisted watchlist completed in %s", time.Since(resolvePersistedStart))

	if d.taintGraph != nil {
		var derivedPaths []string
		for path := range d.taintGraph.State().DerivedFiles {
			derivedPaths = append(derivedPaths, path)
		}
		if len(derivedPaths) > 0 {
			resolveDerivedStart := time.Now()
			derivedEntries, err := d.watcher.ResolveGlobs(derivedPaths)
			if err != nil {
				return fmt.Errorf("resolving derived watchlist: %w", err)
			}
			log.Printf("watcher.ResolveGlobs for derived watchlist completed in %s", time.Since(resolveDerivedStart))
			entries = append(entries, derivedEntries...)
		}
	}

	newCache := make(map[inodeCacheKey]string, len(entries))
	for _, e := range entries {
		newCache[newInodeCacheKey(e.Dev, e.Inode)] = e.Path
	}

	oldCache := d.snapshotInodeCache()

	if d.loader != nil {
		for key, path := range oldCache {
			if _, ok := newCache[key]; ok {
				continue
			}
			if err := d.loader.RemoveSensitiveInode(key.dev, key.inode); err != nil {
				return fmt.Errorf("removing sensitive inode for %s: %w", path, err)
			}
		}
		for key, path := range newCache {
			if _, ok := oldCache[key]; ok {
				continue
			}
			if err := d.loader.AddSensitiveInode(key.dev, key.inode); err != nil {
				return fmt.Errorf("adding sensitive inode for %s: %w", path, err)
			}
		}
	}

	networkWatchResources := append([]string(nil), wl.NetworkDestinations()...)
	// Also collect network destinations from executable entry rules with type="network"
	for _, entry := range wl.Executables {
		for _, r := range entry.Rules {
			if r.Type == "network" && r.IsEnabled() && !r.IsExpired() && r.Resource != "" {
				networkWatchResources = append(networkWatchResources, r.Resource)
			}
		}
	}
	newNetworkWatchCache := d.resolveNetworkWatchEntries(networkWatchResources, time.Now())
	newNetworkWatchHosts := buildNetworkWatchHosts(networkWatchResources)
	oldNetworkWatchCache := d.snapshotNetworkWatchCache()
	if d.loader != nil {
		for key := range oldNetworkWatchCache {
			if _, ok := newNetworkWatchCache[key]; ok {
				continue
			}
			if err := d.loader.DeleteNetworkWatch(key.family, key.ip, key.port); err != nil && !isMissingBPFMapKeyError(err) {
				return fmt.Errorf("removing network watch %s: %w", watchlist.FormatNetworkResource(key.ip, key.port), err)
			}
		}
		for key := range newNetworkWatchCache {
			if _, ok := oldNetworkWatchCache[key]; ok {
				continue
			}
			if err := d.loader.SetNetworkWatch(key.family, key.ip, key.port); err != nil {
				return fmt.Errorf("adding network watch %s: %w", watchlist.FormatNetworkResource(key.ip, key.port), err)
			}
		}
	}

	d.inodeMu.Lock()
	d.inodeCache = newCache
	d.inodeMu.Unlock()
	d.networkWatchMu.Lock()
	d.networkWatchCache = newNetworkWatchCache
	d.networkWatchHosts = newNetworkWatchHosts
	d.networkWatchMu.Unlock()

	log.Printf("loaded %d sensitive paths from %s", len(entries), config.WatchlistPath(d.configDir))

	return nil
}

// applyRule is called by the API server when a prompt response has been
// given. It sets the corresponding BPF policy map entry.
func (d *Daemon) applyRule(r watchlist.Rule, e events.Event) {
	if d.loader == nil {
		return
	}

	var decision uint8
	switch r.Decision {
	case "allow":
		decision = bpf.DecisionAllow
	case "deny":
		decision = bpf.DecisionDeny
	default:
		return
	}

	if e.Type == events.NetworkConnect || e.DestinationIP != "" {
		host := e.DestinationHost
		if host == "" {
			host = e.DestinationIP
		}
		resource := watchlist.FormatNetworkResource(host, e.DestinationPort)
		targets := d.networkTargetsForPolicy(resource, e, time.Now())
		if len(targets) == 0 {
			return
		}
		if err := d.loader.AddTaintedProcess(e.PID); err != nil {
			log.Printf("warning: marking tainted pid %d: %v", e.PID, err)
		}
		for _, target := range targets {
			if err := d.loader.SetNetworkPolicy(e.PID, target.family, target.ip, target.port, decision); err != nil {
				log.Printf("warning: setting BPF network policy for pid %d: %v", e.PID, err)
			}
		}
		return
	}

	pidTgid := uint64(e.PID)<<32 | uint64(e.TGID)

	if err := d.loader.SetPolicy(pidTgid, e.Dev, e.Inode, decision); err != nil {
		log.Printf("warning: setting BPF policy for pid %d: %v", e.PID, err)
	}
}

func (d *Daemon) taintSnapshot() taint.State {
	if d.taintGraph == nil {
		return taint.State{
			LiveProcesses: make(map[uint32]taint.LiveProcess),
			DerivedFiles:  make(map[string]taint.DerivedFile),
		}
	}
	return d.taintGraph.State()
}

func (d *Daemon) recordFileReadTaint(e *events.Event, when time.Time) bool {
	if d.taintGraph == nil || e == nil || e.FilePath == "" {
		return false
	}

	proc, ok := d.taintGraph.RecordFileRead(e.PID, e.UID, e.Username, e.UserKind, e.Executable, e.FilePath, when)
	if !ok {
		return false
	}

	e.Tainted = true
	e.ProviderTags = append([]string(nil), proc.ProviderTags...)
	e.TaintReason = proc.TaintReason

	if d.taintStore != nil {
		if err := d.taintStore.Save(d.taintGraph.State()); err != nil {
			log.Printf("warning: saving taint state: %v", err)
		}
	}
	d.syncTaintedProcessNetworkPolicy(e.PID)

	return true
}

func (d *Daemon) recordExecTaint(pid uint32, executable string, when time.Time) bool {
	if d.taintGraph == nil {
		return false
	}

	lookup := d.parentPIDLookup
	if lookup == nil {
		lookup = readParentPID
	}

	parentPID, err := lookup(pid)
	if err != nil {
		return false
	}

	if !d.taintGraph.RecordChildProcess(parentPID, pid, executable, when) {
		return false
	}

	if d.taintStore != nil {
		if err := d.taintStore.Save(d.taintGraph.State()); err != nil {
			log.Printf("warning: saving taint state: %v", err)
		}
	}
	d.syncTaintedProcessNetworkPolicy(pid)

	return true
}

func (d *Daemon) recordProcessExit(pid uint32, when time.Time) bool {
	if d.taintGraph == nil {
		return false
	}
	if !d.taintGraph.RemoveProcess(pid, when) {
		return false
	}
	if d.taintStore != nil {
		if err := d.taintStore.Save(d.taintGraph.State()); err != nil {
			log.Printf("warning: saving taint state: %v", err)
		}
	}
	return true
}

func (d *Daemon) handleProcessExit(tgid, tid uint32, when time.Time) {
	if d.loader != nil {
		pidTgid := uint64(tgid)<<32 | uint64(tid)
		if err := d.loader.DeletePoliciesForPID(pidTgid); err != nil {
			log.Printf("warning: deleting policies for pid %d: %v", tgid, err)
		}
	}

	// sched_process_exit fires for every thread. Only tear down process-level
	// taint and network state when the thread-group leader exits.
	if tgid != tid {
		return
	}
	if d.loader != nil {
		if err := d.loader.DeleteNetworkPoliciesForPID(tgid); err != nil {
			log.Printf("warning: deleting network policies for pid %d: %v", tgid, err)
		}
	}
	if !d.recordProcessExit(tgid, when) {
		return
	}
	if d.loader == nil {
		return
	}
	if err := d.loader.RemoveTaintedProcess(tgid); err != nil && !isMissingBPFMapKeyError(err) {
		log.Printf("warning: removing tainted pid %d: %v", tgid, err)
	}
}

func (d *Daemon) recordCreatedFile(e *events.Event, when time.Time) bool {
	if d.taintGraph == nil || e == nil || e.FilePath == "" {
		return false
	}

	if !filepath.IsAbs(e.FilePath) {
		if cwd, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", e.PID)); err == nil && cwd != "" {
			e.FilePath = filepath.Clean(filepath.Join(cwd, e.FilePath))
		}
	}

	file, ok := d.taintGraph.RecordCreatedFile(e.PID, e.FilePath, when)
	if !ok {
		return false
	}

	e.Tainted = true
	e.ProviderTags = append([]string(nil), file.ProviderTags...)
	e.TaintReason = file.TaintReason

	if d.taintStore != nil {
		if err := d.taintStore.Save(d.taintGraph.State()); err != nil {
			log.Printf("warning: saving taint state: %v", err)
		}
	}

	if d.store != nil {
		wl := d.store.Get()
		if err := d.applyWatchlist(wl); err != nil {
			log.Printf("warning: reloading watchlist after derived file creation: %v", err)
		}
	}

	return true
}

func (d *Daemon) syncTaintedProcessNetworkPolicy(pid uint32) {
	if d.loader == nil || d.taintGraph == nil {
		return
	}

	state := d.taintGraph.State()
	proc, ok := state.LiveProcesses[pid]
	if !ok {
		return
	}

	if err := d.loader.AddTaintedProcess(pid); err != nil {
		log.Printf("warning: marking tainted pid %d: %v", pid, err)
	}

	if d.providerCache != nil {
		for _, tag := range proc.ProviderTags {
			for _, addr := range d.providerCache.ProviderAddrs(tag) {
				family, ok := networkFamily(addr.String())
				if !ok {
					continue
				}
				if err := d.loader.SetNetworkPolicy(pid, family, addr.String(), 0, bpf.DecisionAllow); err != nil {
					log.Printf("warning: preloading provider network policy for pid %d: %v", pid, err)
				}
			}
		}
	}

	if d.store != nil {
		wl := d.store.Get()
		// Check network entry rules that match this executable
		for _, entry := range wl.Network {
			for _, r := range entry.Rules {
				if !r.IsEnabled() || r.IsExpired() {
					continue
				}
				if !watchlist.MatchesExecutable(r.Executable, proc.Executable) {
					continue
				}
				decision := bpf.DecisionAllow
				if r.Decision == "deny" {
					decision = bpf.DecisionDeny
				}
				for _, target := range d.resolveNetworkPolicyTargets(entry.Destination, time.Now()) {
					if err := d.loader.SetNetworkPolicy(pid, target.family, target.ip, target.port, decision); err != nil {
						log.Printf("warning: preloading stored network policy for pid %d: %v", pid, err)
					}
				}
			}
		}
		// Check executable entry rules with type="network"
		for _, entry := range wl.Executables {
			if !watchlist.MatchesExecutable(entry.Path, proc.Executable) {
				continue
			}
			for _, r := range entry.Rules {
				if !r.IsEnabled() || r.IsExpired() || r.Type != "network" {
					continue
				}
				decision := bpf.DecisionAllow
				if r.Decision == "deny" {
					decision = bpf.DecisionDeny
				}
				for _, target := range d.resolveNetworkPolicyTargets(r.Resource, time.Now()) {
					if err := d.loader.SetNetworkPolicy(pid, target.family, target.ip, target.port, decision); err != nil {
						log.Printf("warning: preloading stored network policy for pid %d: %v", pid, err)
					}
				}
			}
		}
	}
}

func (d *Daemon) syncExecutableNetworkPolicies(pid uint32, executable string, when time.Time) {
	if d.loader == nil || d.store == nil {
		return
	}

	wl := d.store.Get()
	// Check network entry rules that match this executable
	for _, entry := range wl.Network {
		for _, r := range entry.Rules {
			if !r.IsEnabled() || r.IsExpired() {
				continue
			}
			if !watchlist.MatchesExecutable(r.Executable, executable) {
				continue
			}
			decision := bpf.DecisionAllow
			if r.Decision == "deny" {
				decision = bpf.DecisionDeny
			}
			for _, target := range d.resolveNetworkPolicyTargets(entry.Destination, when) {
				if err := d.loader.SetNetworkPolicy(pid, target.family, target.ip, target.port, decision); err != nil {
					log.Printf("warning: preloading stored network policy for pid %d: %v", pid, err)
				}
			}
		}
	}
	// Check executable entry rules with type="network"
	for _, entry := range wl.Executables {
		if !watchlist.MatchesExecutable(entry.Path, executable) {
			continue
		}
		for _, r := range entry.Rules {
			if !r.IsEnabled() || r.IsExpired() || r.Type != "network" {
				continue
			}
			decision := bpf.DecisionAllow
			if r.Decision == "deny" {
				decision = bpf.DecisionDeny
			}
			for _, target := range d.resolveNetworkPolicyTargets(r.Resource, when) {
				if err := d.loader.SetNetworkPolicy(pid, target.family, target.ip, target.port, decision); err != nil {
					log.Printf("warning: preloading stored network policy for pid %d: %v", pid, err)
				}
			}
		}
	}
}

func (d *Daemon) syncAllTaintedProcesses() {
	if d.taintGraph == nil {
		return
	}
	for pid := range d.taintGraph.State().LiveProcesses {
		d.syncTaintedProcessNetworkPolicy(pid)
	}
}

func (d *Daemon) refreshProviderCache(ctx context.Context) {
	if d.providerRefresh == nil {
		return
	}

	if err := d.providerRefresh(ctx); err != nil {
		log.Printf("warning: refreshing provider cache: %v", err)
	} else {
		d.syncAllTaintedProcesses()
	}

	if d.providerRefreshInterval <= 0 {
		return
	}

	ticker := time.NewTicker(d.providerRefreshInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := d.providerRefresh(ctx); err != nil {
				log.Printf("warning: refreshing provider cache: %v", err)
				continue
			}
			d.syncAllTaintedProcesses()
		}
	}
}

func (d *Daemon) markNetworkEventTaint(e *events.Event) bool {
	if d.taintGraph == nil || e == nil {
		return false
	}

	state := d.taintGraph.State()
	proc, ok := state.LiveProcesses[e.PID]
	if !ok {
		return false
	}

	e.Tainted = true
	e.ProviderTags = append([]string(nil), proc.ProviderTags...)
	e.TaintReason = proc.TaintReason
	return true
}

func (d *Daemon) prepareNetworkEvent(e *events.Event, when time.Time) bool {
	if e == nil {
		return false
	}

	if strings.TrimSpace(e.Decision) == "" {
		e.Decision = "pending"
	}

	tainted := d.markNetworkEventTaint(e)
	if tainted && strings.EqualFold(e.Decision, "pending") {
		e.Decision = "denied"
	}
	if !tainted && strings.EqualFold(e.Decision, "pending") {
		return false
	}

	d.annotateNetworkEventHostname(e, when)
	return true
}

func (d *Daemon) annotateDeniedEventReview(e *events.Event, when time.Time) {
	if e == nil || !strings.EqualFold(e.Decision, "denied") {
		if e != nil {
			e.NeedsReview = false
		}
		return
	}

	resourceType, resourceValue := daemonResourceInfoForEvent(*e)
	if d.silenceStore != nil && d.silenceStore.IsSilenced(daemonExecutableForEvent(*e), resourceType, resourceValue) {
		reviewedAt := when
		e.ReviewedAt = &reviewedAt
		e.ReviewAction = "silenced_exact_match"
		e.NeedsReview = false
		return
	}

	e.NeedsReview = true
}

func (d *Daemon) resolveFileAccessDecision(e events.Event) events.Event {
	if e.Decision != "pending" {
		return e
	}

	if d.store == nil {
		e.Decision = "allowed"
		return e
	}

	rule, ok := d.store.LookupRule(e.Executable, "file", e.FilePath)
	if !ok {
		e.Decision = "allowed"
		return e
	}

	pidTgid := uint64(e.PID)<<32 | uint64(e.TGID)
	var decision uint8
	switch rule.Decision {
	case "allow":
		decision = bpf.DecisionAllow
	case "deny":
		decision = bpf.DecisionDeny
	default:
		e.Decision = "allowed"
		return e
	}

	if d.loader != nil {
		if err := d.loader.SetPolicy(pidTgid, e.Dev, e.Inode, decision); err != nil {
			log.Printf("warning: setting policy from store: %v", err)
		}
	}

	e.Decision = ruleDecisionName(rule.Decision)
	return e
}

// readFileEvents reads file access audit events from the BPF ring buffer.
func (d *Daemon) readFileEvents(ctx context.Context) {
	reader, err := d.loader.EventReader()
	if err != nil {
		log.Printf("error: creating file event reader: %v", err)
		return
	}
	defer reader.Close()

	go func() {
		<-ctx.Done()
		reader.Close()
	}()

	for {
		record, err := reader.Read()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if err == ringbuf.ErrClosed {
				return
			}
			log.Printf("error: reading file event: %v", err)
			continue
		}

		if len(record.RawSample) < 44 {
			continue
		}

		e := parseAuditEvent(record.RawSample)
		populateEventActor(&e)
		e.Executable = procutil.ResolveExecutable(e.PID, e.Comm)
		e.FilePath = d.resolveInodePath(e.Dev, e.Inode)
		e.Type = events.FileAccess
		d.recordFileReadTaint(&e, time.Now())
		e = d.resolveFileAccessDecision(e)
		d.annotateDeniedEventReview(&e, time.Now())

		recorded, ok := d.processor.RecordEvent(e)
		if ok {
			d.server.Hub().BroadcastTyped("event", recorded)
		}
	}
}

// readNetworkEvents reads outbound network audit events from the BPF ring buffer.
func (d *Daemon) readNetworkEvents(ctx context.Context) {
	reader, err := d.loader.NetworkEventReader()
	if err != nil {
		log.Printf("error: creating network event reader: %v", err)
		return
	}
	defer reader.Close()

	go func() {
		<-ctx.Done()
		reader.Close()
	}()

	for {
		record, err := reader.Read()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if err == ringbuf.ErrClosed {
				return
			}
			log.Printf("error: reading network event: %v", err)
			continue
		}

		if len(record.RawSample) < 52 {
			continue
		}

		e := parseNetworkEvent(record.RawSample)
		when := time.Now()
		populateEventActor(&e)
		e.Executable = procutil.ResolveExecutable(e.PID, e.Comm)
		if !d.prepareNetworkEvent(&e, when) {
			continue
		}
		d.annotateDeniedEventReview(&e, when)
		recorded, ok := d.processor.RecordEvent(e)
		if ok {
			d.server.Hub().BroadcastTyped("event", recorded)
		}
	}
}

func (d *Daemon) readDNSLookupEvents(ctx context.Context) {
	reader, err := d.loader.DNSLookupEventReader()
	if err != nil {
		log.Printf("error: creating dns lookup event reader: %v", err)
		return
	}
	defer reader.Close()

	go func() {
		<-ctx.Done()
		reader.Close()
	}()

	for {
		record, err := reader.Read()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if err == ringbuf.ErrClosed {
				return
			}
			log.Printf("error: reading dns lookup event: %v", err)
			continue
		}

		if len(record.RawSample) < 284 {
			continue
		}

		lookup := parseDNSLookupEvent(record.RawSample)
		when := time.Now()
		addrs := d.resolveObservedHostname(lookup.Host, when)
		if len(addrs) == 0 {
			continue
		}
		d.observeHostnameLookup(lookup.PID, lookup.Host, addrs, when)
	}
}

// readCreateEvents reads tainted file-creation events from the BPF ring buffer.
func (d *Daemon) readCreateEvents(ctx context.Context) {
	reader, err := d.loader.CreateEventReader()
	if err != nil {
		log.Printf("error: creating create event reader: %v", err)
		return
	}
	defer reader.Close()

	go func() {
		<-ctx.Done()
		reader.Close()
	}()

	for {
		record, err := reader.Read()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if err == ringbuf.ErrClosed {
				return
			}
			log.Printf("error: reading create event: %v", err)
			continue
		}

		if len(record.RawSample) < 284 {
			continue
		}

		e := parseCreateEvent(record.RawSample)
		populateEventActor(&e)
		e.Executable = procutil.ResolveExecutable(e.PID, e.Comm)
		if !d.recordCreatedFile(&e, time.Now()) {
			continue
		}

		recorded, ok := d.processor.RecordEvent(e)
		if ok {
			d.server.Hub().BroadcastTyped("event", recorded)
		}
	}
}

// readExecEvents reads process exec events from the BPF ring buffer.
func (d *Daemon) readExecEvents(ctx context.Context) {
	reader, err := d.loader.ExecEventReader()
	if err != nil {
		log.Printf("error: creating exec event reader: %v", err)
		return
	}
	defer reader.Close()

	go func() {
		<-ctx.Done()
		reader.Close()
	}()

	for {
		record, err := reader.Read()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if err == ringbuf.ErrClosed {
				return
			}
			log.Printf("error: reading exec event: %v", err)
			continue
		}

		if len(record.RawSample) < 24 {
			continue
		}

		r := bytes.NewReader(record.RawSample)
		var pid, tgid uint32
		binary.Read(r, nativeEndian, &pid)
		binary.Read(r, nativeEndian, &tgid)
		commBytes := make([]byte, 16)
		r.Read(commBytes)

		exe := procutil.ResolveExecutable(pid, nullTermString(commBytes))
		when := time.Now()
		d.recordExecTaint(pid, exe, when)
		pidTgid := uint64(pid)<<32 | uint64(tgid)

		// Pre-populate BPF policy map for all known file rules on this exe.
		wl := d.store.Get()
		for _, entry := range wl.Files {
			for _, r := range entry.Rules {
				if !r.IsEnabled() || r.IsExpired() {
					continue
				}
				if !watchlist.MatchesExecutable(r.Executable, exe) {
					continue
				}

				var decision uint8
				switch r.Decision {
				case "allow":
					decision = bpf.DecisionAllow
				case "deny":
					decision = bpf.DecisionDeny
				default:
					continue
				}

				// Find matching inodes via inodeCache. For glob resource
				// values we may match multiple files.
				d.inodeMu.RLock()
				for k, p := range d.inodeCache {
					if !watchlist.MatchesPath(entry.Path, p) {
						continue
					}
					if err := d.loader.SetPolicy(pidTgid, k.dev, k.inode, decision); err != nil {
						log.Printf("warning: pre-populating policy for pid %d: %v", pid, err)
					}
				}
				d.inodeMu.RUnlock()
			}
		}

		d.syncExecutableNetworkPolicies(pid, exe, when)
		d.syncTaintedProcessNetworkPolicy(pid)
	}
}

// readExitEvents reads process exit events from the BPF ring buffer.
func (d *Daemon) readExitEvents(ctx context.Context) {
	reader, err := d.loader.ExitEventReader()
	if err != nil {
		log.Printf("error: creating exit event reader: %v", err)
		return
	}
	defer reader.Close()

	go func() {
		<-ctx.Done()
		reader.Close()
	}()

	for {
		record, err := reader.Read()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if err == ringbuf.ErrClosed {
				return
			}
			log.Printf("error: reading exit event: %v", err)
			continue
		}

		if len(record.RawSample) < 8 {
			continue
		}

		r := bytes.NewReader(record.RawSample)
		var tgid, tid uint32
		binary.Read(r, nativeEndian, &tgid)
		binary.Read(r, nativeEndian, &tid)

		d.handleProcessExit(tgid, tid, time.Now())
	}
}

// forwardPrompts reads prompts from the processor and broadcasts them via WebSocket,
// also triggering desktop notifications.
func (d *Daemon) forwardPrompts(ctx context.Context) {
	ch := d.processor.Prompts()
	for {
		select {
		case <-ctx.Done():
			return
		case prompt := <-ch:
			d.server.Hub().BroadcastTyped("prompt", prompt)
			if d.notifier != nil {
				go func(prompt events.Prompt) {
					if err := d.notifier.NotifyPrompt(prompt); err != nil {
						log.Printf("warning: sending prompt notification: %v", err)
					}
				}(prompt)
			}
		}
	}
}

// parseAuditEvent parses an audit_event struct from the BPF ring buffer.
// Layout: tgid(0-3), tid(4-7), uid(8-11), dev(12-15), inode(16-23), decision(24-27), comm(28-43).
// BPF tgid = userspace PID (stored in Event.PID), BPF tid = kernel thread ID (stored in Event.TGID).
func parseAuditEvent(data []byte) events.Event {
	r := bytes.NewReader(data)
	var pid, tgid, uid, dev, decision uint32
	var inode uint64
	commBytes := make([]byte, 16)

	binary.Read(r, nativeEndian, &pid)
	binary.Read(r, nativeEndian, &tgid)
	binary.Read(r, nativeEndian, &uid)
	binary.Read(r, nativeEndian, &dev)
	binary.Read(r, nativeEndian, &inode)
	binary.Read(r, nativeEndian, &decision)
	r.Read(commBytes)

	return events.Event{
		PID:      pid,
		TGID:     tgid,
		UID:      uid,
		Dev:      dev,
		Inode:    inode,
		Comm:     nullTermString(commBytes),
		Decision: bpfDecisionName(uint8(decision)),
	}
}

func parseNetworkEvent(data []byte) events.Event {
	r := bytes.NewReader(data)
	var pid, tgid, uid, decision uint32
	var family, port uint16
	addr := make([]byte, 16)
	commBytes := make([]byte, 16)

	binary.Read(r, nativeEndian, &pid)
	binary.Read(r, nativeEndian, &tgid)
	binary.Read(r, nativeEndian, &uid)
	binary.Read(r, nativeEndian, &decision)
	binary.Read(r, nativeEndian, &family)
	binary.Read(r, nativeEndian, &port)
	r.Read(addr)
	r.Read(commBytes)

	destIP := ""
	switch family {
	case 2:
		destIP = net.IP(addr[:4]).String()
	case 10:
		destIP = net.IP(addr[:16]).String()
	}

	return events.Event{
		Type:            events.NetworkConnect,
		PID:             pid,
		TGID:            tgid,
		UID:             uid,
		Comm:            nullTermString(commBytes),
		DestinationIP:   destIP,
		DestinationPort: port,
		Decision:        bpfDecisionName(uint8(decision)),
	}
}

type dnsLookupEvent struct {
	PID  uint32
	TGID uint32
	UID  uint32
	Host string
	Comm string
}

func parseDNSLookupEvent(data []byte) dnsLookupEvent {
	r := bytes.NewReader(data)
	var pid, tgid, uid uint32
	hostBytes := make([]byte, 256)
	commBytes := make([]byte, 16)

	binary.Read(r, nativeEndian, &pid)
	binary.Read(r, nativeEndian, &tgid)
	binary.Read(r, nativeEndian, &uid)
	r.Read(hostBytes)
	r.Read(commBytes)

	return dnsLookupEvent{
		PID:  pid,
		TGID: tgid,
		UID:  uid,
		Host: nullTermString(hostBytes),
		Comm: nullTermString(commBytes),
	}
}

func parseCreateEvent(data []byte) events.Event {
	r := bytes.NewReader(data)
	var pid, tgid, uid uint32
	pathBytes := make([]byte, 256)
	commBytes := make([]byte, 16)

	binary.Read(r, nativeEndian, &pid)
	binary.Read(r, nativeEndian, &tgid)
	binary.Read(r, nativeEndian, &uid)
	r.Read(pathBytes)
	r.Read(commBytes)

	return events.Event{
		Type:     events.FileCreate,
		PID:      pid,
		TGID:     tgid,
		UID:      uid,
		FilePath: nullTermString(pathBytes),
		Comm:     nullTermString(commBytes),
		Decision: "allowed",
	}
}

func bpfDecisionName(decision uint8) string {
	switch decision {
	case bpf.DecisionAllow:
		return "allowed"
	case bpf.DecisionDeny:
		return "denied"
	default:
		return "pending"
	}
}

func ruleDecisionName(decision string) string {
	switch decision {
	case "allow":
		return "allowed"
	case "deny":
		return "denied"
	default:
		return "pending"
	}
}

func populateEventActor(e *events.Event) {
	if e == nil {
		return
	}
	actor := userctx.ActorForUID(e.UID)
	e.Username = actor.Username
	e.UserKind = actor.UserKind
}

func readParentPID(pid uint32) (uint32, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, err
	}

	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "PPid:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			break
		}
		value, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil {
			return 0, err
		}
		return uint32(value), nil
	}

	return 0, fmt.Errorf("ppid not found for pid %d", pid)
}

func networkFamily(ip string) (uint16, bool) {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return 0, false
	}
	if parsed.To4() != nil {
		return 2, true
	}
	return 10, true
}

type resolvedNetworkTarget struct {
	ip     string
	port   uint16
	family uint16
}

func (d *Daemon) observeHostnameLookup(pid uint32, host string, addrs []netip.Addr, when time.Time) {
	d.ensureHostnameLookupCache().StoreLookup(pid, host, addrs, when)
	d.extendNetworkWatchForLookup(host, addrs)
}

func (d *Daemon) resolveObservedHostname(host string, when time.Time) []netip.Addr {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil
	}
	if parsed, err := netip.ParseAddr(host); err == nil && parsed.IsValid() {
		return []netip.Addr{parsed.Unmap()}
	}
	cache := d.ensureHostnameLookupCache()
	if addrs := cache.LookupHost(host, when); len(addrs) > 0 {
		return addrs
	}
	if d.dnsResolver == nil {
		return nil
	}
	addrs, err := d.dnsResolver.LookupNetIP(context.Background(), "ip", host)
	if err != nil || len(addrs) == 0 {
		return nil
	}
	cache.StoreLookup(0, host, addrs, when)
	return cache.LookupHost(host, when)
}

func (d *Daemon) annotateNetworkEventHostname(e *events.Event, when time.Time) {
	if e == nil || e.DestinationIP == "" {
		return
	}
	host, ok := d.ensureHostnameLookupCache().MatchProcessIP(e.PID, e.DestinationIP, when)
	if !ok {
		return
	}
	e.DestinationHost = host
}

func (d *Daemon) ensureHostnameLookupCache() *hostnameLookupCache {
	if d.hostnameLookups == nil {
		d.hostnameLookups = newHostnameLookupCache(5 * time.Minute)
	}
	return d.hostnameLookups
}

func (d *Daemon) networkTargetsForPolicy(resource string, e events.Event, when time.Time) []resolvedNetworkTarget {
	if e.DestinationIP != "" {
		family, ok := networkFamily(e.DestinationIP)
		if !ok {
			return nil
		}
		return []resolvedNetworkTarget{{
			ip:     e.DestinationIP,
			port:   e.DestinationPort,
			family: family,
		}}
	}
	return d.resolveNetworkPolicyTargets(resource, when)
}

func (d *Daemon) resolveNetworkPolicyTargets(resource string, when time.Time) []resolvedNetworkTarget {
	host, port, ok := watchlist.ParseNetworkResource(resource)
	if !ok {
		return nil
	}

	if family, ok := networkFamily(host); ok {
		return []resolvedNetworkTarget{{
			ip:     host,
			port:   port,
			family: family,
		}}
	}

	addrs := d.resolveObservedHostname(host, when)

	targets := make([]resolvedNetworkTarget, 0, len(addrs))
	for _, addr := range addrs {
		family, ok := networkFamily(addr.String())
		if !ok {
			continue
		}
		targets = append(targets, resolvedNetworkTarget{
			ip:     addr.String(),
			port:   port,
			family: family,
		})
	}
	return targets
}

// nullTermString returns the string up to (but not including) the first null byte.
func nullTermString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func eventResourceLabel(e events.Event) string {
	if e.FilePath != "" {
		return e.FilePath
	}
	host := e.DestinationHost
	if host == "" {
		host = e.DestinationIP
	}
	if host == "" {
		return ""
	}
	return watchlist.FormatNetworkResource(host, e.DestinationPort)
}

func daemonExecutableForEvent(e events.Event) string {
	if e.Executable != "" {
		return e.Executable
	}
	return procutil.ResolveExecutable(e.PID, e.Comm)
}

func daemonResourceInfoForEvent(e events.Event) (resourceType, resourceValue string) {
	if e.Type == events.NetworkConnect || e.DestinationIP != "" {
		host := e.DestinationHost
		if host == "" {
			host = e.DestinationIP
		}
		return "network", watchlist.FormatNetworkResource(host, e.DestinationPort)
	}
	return "file", e.FilePath
}

func (d *Daemon) resolveNetworkWatchEntries(resources []string, when time.Time) map[networkWatchCacheKey]struct{} {
	entries := make(map[networkWatchCacheKey]struct{})
	for _, resource := range resources {
		normalized, ok := watchlist.NormalizeNetworkResource(resource)
		if !ok {
			log.Printf("warning: ignoring invalid network watchlist entry %q", resource)
			continue
		}
		targets := d.resolveNetworkPolicyTargets(normalized, when)
		if len(targets) == 0 {
			log.Printf("warning: ignoring unresolved network watchlist entry %q", resource)
			continue
		}
		for _, target := range targets {
			entries[networkWatchCacheKey{
				family: target.family,
				ip:     target.ip,
				port:   target.port,
			}] = struct{}{}
		}
	}
	return entries
}

func (d *Daemon) snapshotNetworkWatchCache() map[networkWatchCacheKey]struct{} {
	d.networkWatchMu.RLock()
	defer d.networkWatchMu.RUnlock()

	out := make(map[networkWatchCacheKey]struct{}, len(d.networkWatchCache))
	for key := range d.networkWatchCache {
		out[key] = struct{}{}
	}
	return out
}

func buildNetworkWatchHosts(resources []string) map[string]map[uint16]struct{} {
	hosts := make(map[string]map[uint16]struct{})
	for _, resource := range resources {
		normalized, ok := watchlist.NormalizeNetworkResource(resource)
		if !ok {
			continue
		}
		host, port, ok := watchlist.ParseNetworkResource(normalized)
		if !ok {
			continue
		}
		if _, ok := networkFamily(host); ok {
			continue
		}
		host = normalizeObservedHostname(host)
		if host == "" {
			continue
		}
		if _, ok := hosts[host]; !ok {
			hosts[host] = make(map[uint16]struct{})
		}
		hosts[host][port] = struct{}{}
	}
	return hosts
}

func (d *Daemon) extendNetworkWatchForLookup(host string, addrs []netip.Addr) {
	host = normalizeObservedHostname(host)
	addrs = normalizeLookupAddrs(addrs)
	if host == "" || len(addrs) == 0 {
		return
	}

	d.networkWatchMu.Lock()
	defer d.networkWatchMu.Unlock()

	ports := d.networkWatchHosts[host]
	if len(ports) == 0 {
		return
	}
	if d.networkWatchCache == nil {
		d.networkWatchCache = make(map[networkWatchCacheKey]struct{})
	}

	for _, addr := range addrs {
		family, ok := networkFamily(addr.String())
		if !ok {
			continue
		}
		for port := range ports {
			key := networkWatchCacheKey{
				family: family,
				ip:     addr.String(),
				port:   port,
			}
			if _, exists := d.networkWatchCache[key]; exists {
				continue
			}
			if d.loader != nil {
				if err := d.loader.SetNetworkWatch(key.family, key.ip, key.port); err != nil {
					log.Printf("warning: extending network watch for %s: %v", watchlist.FormatNetworkResource(host, port), err)
					continue
				}
			}
			d.networkWatchCache[key] = struct{}{}
		}
	}
}

func isMissingBPFMapKeyError(err error) bool {
	return errors.Is(err, ebpf.ErrKeyNotExist) || strings.Contains(err.Error(), "key does not exist")
}

// resolveInodePath resolves a (dev, inode) pair to a file path via inodeCache.
// Falls back to "inode:dev:ino" if not found.
func (d *Daemon) resolveInodePath(dev uint32, inode uint64) string {
	d.inodeMu.RLock()
	path, ok := d.inodeCache[newInodeCacheKey(dev, inode)]
	d.inodeMu.RUnlock()
	if ok {
		return path
	}
	return fmt.Sprintf("inode:%d:%d", dev, inode)
}

func (d *Daemon) snapshotInodeCache() map[inodeCacheKey]string {
	d.inodeMu.RLock()
	defer d.inodeMu.RUnlock()

	snapshot := make(map[inodeCacheKey]string, len(d.inodeCache))
	for key, path := range d.inodeCache {
		snapshot[key] = path
	}
	return snapshot
}
