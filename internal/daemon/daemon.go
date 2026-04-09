package daemon

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/victortrac/narc/internal/api"
	"github.com/victortrac/narc/internal/auth"
	"github.com/victortrac/narc/internal/bpf"
	"github.com/victortrac/narc/internal/config"
	"github.com/victortrac/narc/internal/events"
	"github.com/victortrac/narc/internal/procutil"
	"github.com/victortrac/narc/internal/review"
	"github.com/victortrac/narc/internal/taint"
	"github.com/victortrac/narc/internal/userctx"
	"github.com/victortrac/narc/internal/watchlist"
	"golang.org/x/sys/unix"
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
	Verbosity Verbosity
}

type Verbosity int

const (
	VerbosityInfo Verbosity = iota
	VerbosityDebug
)

func ParseVerbosity(value string) (Verbosity, error) {
	switch strings.ToUpper(strings.TrimSpace(value)) {
	case "", "INFO":
		return VerbosityInfo, nil
	case "DEBUG":
		return VerbosityDebug, nil
	default:
		return VerbosityInfo, fmt.Errorf("invalid verbosity %q (expected INFO or DEBUG)", value)
	}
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
	SetExecutableNetworkPolicy(dev uint32, inode uint64, family uint16, ip string, port uint16, decision uint8) error
	DeleteExecutableNetworkPolicy(dev uint32, inode uint64, family uint16, ip string, port uint16) error
	SetNetworkWatch(family uint16, ip string, port uint16) error
	DeleteNetworkWatch(family uint16, ip string, port uint16) error
	SetHostnameWatch(host string, port uint16) error
	DeleteHostnameWatch(host string, port uint16) error
	SetHostnameWatchPorts(host string, ports []uint16) error
	DeleteHostnameWatchPorts(host string) error
	SetExecutableHostnamePolicy(dev uint32, inode uint64, host string, port uint16, decision uint8) error
	DeleteExecutableHostnamePolicy(dev uint32, inode uint64, host string, port uint16) error
	SetExecutableHostnamePortPolicies(dev uint32, inode uint64, host string, entries []bpf.HostPortDecision) error
	DeleteExecutableHostnamePortPolicies(dev uint32, inode uint64, host string) error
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
	config                         config.Config
	configDir                      string
	token                          string
	verbosity                      Verbosity
	store                          *watchlist.Store
	silenceStore                   *review.Store
	processor                      *events.Processor
	watcher                        *watchlist.Manager
	loader                         eventLoader
	server                         *api.Server
	notifier                       promptNotifier
	cancel                         context.CancelFunc
	taintStore                     *taint.Store
	taintGraph                     *taint.Graph
	providerCache                  *taint.ProviderCache
	dnsResolver                    taint.NetIPResolver
	seedResolvers                  []taint.NetIPResolver
	hostnameLookups                *hostnameLookupCache
	providerRefresh                func(context.Context) error
	providerRefreshInterval        time.Duration
	resolvedNetworkRefreshInterval time.Duration
	watchlistRefreshInterval       time.Duration
	parentPIDLookup                func(uint32) (uint32, error)
	// (dev,inode) -> path, protected by inodeMu
	inodeMu                  sync.RWMutex
	inodeCache               map[inodeCacheKey]string
	networkWatchMu           sync.RWMutex
	networkWatchCache        map[networkWatchCacheKey]struct{}
	networkWatchHosts        map[string]map[uint16]struct{}
	hostnameWatchCache       map[hostnameTemplateCacheKey]struct{}
	hostnameWatchPortsCache  map[string][]uint16
	hostnamePolicyCache      map[hostnamePolicyTemplateCacheKey]uint8
	hostnamePortPolicyCache  map[hostnamePolicyPortsCacheKey][]bpf.HostPortDecision
	executableNetCache       map[executableNetworkPolicyCacheKey]uint8
	promptedNetworkMu        sync.RWMutex
	promptedNetworkProcesses map[uint32]promptedNetworkProcessState
	networkWatchlistSig      string
	networkResyncPending     bool
	resolvedNetworkPrimed    bool
	resolvedNetworkRefreshCh chan struct{}
	enforcementMu            sync.RWMutex
	enforcementPaused        bool
	statusMu                 sync.RWMutex
	lastEnforcementChange    string
}

type networkWatchCacheKey struct {
	family uint16
	ip     string
	port   uint16
}

type hostnameTemplateCacheKey struct {
	host string
	port uint16
}

type hostnamePolicyTemplateCacheKey struct {
	host  string
	port  uint16
	dev   uint32
	inode uint64
}

type hostnamePolicyPortsCacheKey struct {
	host  string
	dev   uint32
	inode uint64
}

type executableNetworkPolicyCacheKey struct {
	dev    uint32
	inode  uint64
	family uint16
	ip     string
	port   uint16
}

type promptedNetworkProcessState struct {
	executable        string
	ephemeralPolicies []ephemeralPromptedNetworkPolicy
}

type ephemeralPromptedNetworkPolicy struct {
	decision uint8
	expires  time.Time
	targets  []resolvedNetworkTarget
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

func (d *Daemon) debugf(format string, args ...any) {
	if d == nil || d.verbosity != VerbosityDebug {
		return
	}
	log.Printf("debug: "+format, args...)
}

func (d *Daemon) infof(format string, args ...any) {
	log.Printf("info: "+format, args...)
}

func liveEventTime(e events.Event) string {
	timestamp := e.Timestamp
	if timestamp.IsZero() {
		timestamp = time.Now()
	}
	return timestamp.Format("15:04:05")
}

func liveEventDecision(e events.Event) string {
	decision := strings.TrimSpace(e.Decision)
	if decision == "" {
		decision = "pending"
	}
	return strings.ToUpper(decision)
}

func liveEventExecutable(e events.Event) string {
	if value := strings.TrimSpace(e.Executable); value != "" {
		return value
	}
	if value := strings.TrimSpace(e.Comm); value != "" {
		return value
	}
	return "unknown"
}

func liveEventResource(e events.Event) string {
	if value := strings.TrimSpace(e.FilePath); value != "" {
		return value
	}

	host := strings.TrimSpace(e.DestinationHost)
	if host == "" {
		host = strings.TrimSpace(e.DestinationIP)
	}
	if host == "" {
		return ""
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("%s:%d", host, e.DestinationPort)
}

func liveEventDisplayExecutable(e events.Event) string {
	executable := liveEventExecutable(e)
	if e.PID == 0 {
		return executable
	}
	return fmt.Sprintf("%s (PID: %d)", executable, e.PID)
}

func liveEventDisplayResource(e events.Event) string {
	if e.FilePath != "" {
		return e.FilePath
	}

	host := strings.TrimSpace(e.DestinationHost)
	ip := strings.TrimSpace(e.DestinationIP)
	port := e.DestinationPort

	hostDisplay := host
	if strings.Contains(hostDisplay, ":") && !strings.HasPrefix(hostDisplay, "[") {
		hostDisplay = "[" + hostDisplay + "]"
	}

	ipDisplay := ip
	if strings.Contains(ipDisplay, ":") && !strings.HasPrefix(ipDisplay, "[") {
		ipDisplay = "[" + ipDisplay + "]"
	}

	hostNormalized := strings.Trim(host, "[]")
	ipNormalized := strings.Trim(ip, "[]")
	if host != "" && ip != "" && hostNormalized != ipNormalized {
		return fmt.Sprintf("%s:%d (IP: %s:%d)", hostDisplay, port, ipDisplay, port)
	}
	if hostDisplay == "" && ipDisplay == "" {
		return ""
	}
	return fmt.Sprintf("%s:%d", firstNonEmpty(hostDisplay, ipDisplay), port)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func liveEventTaint(e events.Event) string {
	if !e.Tainted {
		return "clean"
	}
	if len(e.ProviderTags) > 0 {
		return strings.Join(e.ProviderTags, ", ")
	}
	if value := strings.TrimSpace(e.TaintReason); value != "" {
		return value
	}
	return "tainted"
}

func formatLiveEventLog(e events.Event) string {
	return fmt.Sprintf("%s | %s | %s -> %s | %s", liveEventTime(e), liveEventDecision(e), liveEventDisplayExecutable(e), liveEventDisplayResource(e), liveEventTaint(e))
}

func (d *Daemon) logLiveEvent(e events.Event) {
	d.infof("%s", formatLiveEventLog(e))
}

// New creates a new Daemon with the given options.
func New(opts Options) (*Daemon, error) {
	configDir := opts.ConfigDir
	if configDir == "" {
		configDir = filepath.Join(userctx.RealHomeDir(), ".config", "narc")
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
	providerResolver := taint.NewTrustedResolver(cfg.TrustedDNSServers)

	inodeCache := make(map[inodeCacheKey]string)

	d := &Daemon{
		config:                         cfg,
		configDir:                      configDir,
		token:                          token,
		verbosity:                      opts.Verbosity,
		store:                          store,
		silenceStore:                   silenceStore,
		taintStore:                     taintStore,
		processor:                      proc,
		watcher:                        watchlist.NewManager(userctx.RealHomeDir()),
		taintGraph:                     taint.NewGraphWithState(taint.DefaultClassifier{}, taintState),
		providerCache:                  taint.NewProviderCache(providerResolver, defaultProviderDomains),
		// Watchlist enforcement must resolve through the local system resolver so
		// preseeded IP rules match what local processes like curl will actually use.
		dnsResolver:                    net.DefaultResolver,
		// Proactive hostname expansion can safely union the system resolver with
		// trusted upstream resolvers to arm more concrete IP rules before first use.
		seedResolvers:                  []taint.NetIPResolver{net.DefaultResolver, providerResolver},
		hostnameLookups:                newHostnameLookupCache(5 * time.Minute),
		providerRefresh:                nil,
		providerRefreshInterval:        15 * time.Minute,
		resolvedNetworkRefreshInterval: 15 * time.Second,
		watchlistRefreshInterval:       15 * time.Second,
		parentPIDLookup:                readParentPID,
		inodeCache:                     inodeCache,
		networkWatchCache:              make(map[networkWatchCacheKey]struct{}),
		networkWatchHosts:              make(map[string]map[uint16]struct{}),
		hostnameWatchPortsCache:        make(map[string][]uint16),
		hostnamePortPolicyCache:        make(map[hostnamePolicyPortsCacheKey][]bpf.HostPortDecision),
		executableNetCache:             make(map[executableNetworkPolicyCacheKey]uint8),
		promptedNetworkProcesses:       make(map[uint32]promptedNetworkProcessState),
		resolvedNetworkRefreshCh:       make(chan struct{}, 1),
		enforcementPaused:              cfg.EnforcementPaused,
	}
	if d.providerCache != nil {
		d.providerRefresh = d.providerCache.Refresh
	}

	d.server = api.NewServer(store, silenceStore, proc, token, cfg.Port, configDir, d.applyRule, d.applyWatchlist, d.taintSnapshot, nil, d.EnforcementPaused, d.SetEnforcementPaused)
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

	d.debugf("narc config dir: %s", d.configDir)

	if !noBPF {
		bpfLoadStart := time.Now()
		loader, err := bpf.Load()
		if err != nil {
			return fmt.Errorf("loading BPF: %w", err)
		}
		d.debugf("bpf.Load completed in %s", time.Since(bpfLoadStart))
		d.loader = loader

		d.syncAllTaintedProcesses()
	}
	if err := d.loadWatchlist(); err != nil {
		log.Printf("warning: loading watchlist: %v", err)
	}
	if !noBPF {
		if err := d.refreshResolvedNetworkState(time.Now()); err != nil {
			log.Printf("warning: refreshing resolved network state during startup: %v", err)
		}

		go d.readFileEvents(runCtx)
		go d.readCreateEvents(runCtx)
		go d.readDNSLookupEvents(runCtx)
		go d.readNetworkEvents(runCtx)
		go d.readExecEvents(runCtx)
		go d.readExitEvents(runCtx)
		go d.forwardPrompts(runCtx)
		go d.refreshProviderCache(runCtx)
		go d.refreshResolvedNetworkLoop(runCtx)
	}
	go d.watchWatchlistLoop(runCtx)
	go d.refreshWatchlistLoop(runCtx)

	d.infof("narc daemon starting on %s", auth.BootstrapURL(d.config.Port, d.token))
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

// HasUnackedDenies reports whether any denied events still need review.
func (d *Daemon) HasUnackedDenies() bool {
	if d == nil || d.processor == nil {
		return false
	}
	return d.processor.HasUnackedDenies()
}

// RecentDeniedEvents returns the most recent denied events first.
func (d *Daemon) RecentDeniedEvents(n int) []events.Event {
	if d == nil || d.processor == nil {
		return nil
	}
	return d.processor.RecentDeniedEvents(n)
}

// Subscribe notifies callers when the event log changes.
func (d *Daemon) Subscribe() <-chan struct{} {
	if d == nil || d.processor == nil {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return d.processor.Subscribe()
}

// LastEnforcementChange returns the most recent enforcement state-change message for tray display.
func (d *Daemon) LastEnforcementChange() string {
	if d == nil {
		return ""
	}
	d.statusMu.RLock()
	defer d.statusMu.RUnlock()
	return d.lastEnforcementChange
}

// EnforcementPaused reports whether watchlist rule enforcement is paused.
func (d *Daemon) EnforcementPaused() bool {
	if d == nil {
		return false
	}
	d.enforcementMu.RLock()
	defer d.enforcementMu.RUnlock()
	return d.enforcementPaused
}

// SetEnforcementPaused updates the persisted enforcement pause state.
func (d *Daemon) SetEnforcementPaused(paused bool) error {
	if d == nil {
		return nil
	}

	d.enforcementMu.Lock()
	previous := d.enforcementPaused
	d.enforcementPaused = paused
	d.config.EnforcementPaused = paused
	cfg := d.config
	d.enforcementMu.Unlock()

	if d.configDir == "" {
		if err := d.refreshEnforcementState(time.Now()); err != nil {
			return err
		}
		if previous != paused {
			d.recordEnforcementChange(paused)
		}
		if d.server != nil {
			if err := d.server.BroadcastSettings(); err != nil {
				return err
			}
		}
		return nil
	}
	if err := config.Save(d.configDir, cfg); err != nil {
		return err
	}
	if err := d.refreshEnforcementState(time.Now()); err != nil {
		return err
	}
	if previous != paused {
		d.recordEnforcementChange(paused)
	}
	if d.server != nil {
		if err := d.server.BroadcastSettings(); err != nil {
			return err
		}
	}
	return nil
}

func (d *Daemon) recordEnforcementChange(paused bool) {
	if d == nil {
		return
	}

	message := enforcementChangeMessage(paused)
	d.statusMu.Lock()
	d.lastEnforcementChange = message
	d.statusMu.Unlock()

	d.infof("%s", message)
	if d.processor != nil {
		d.processor.NotifyChanged()
	}
}

func enforcementChangeMessage(paused bool) string {
	if paused {
		return "Enforcement paused"
	}
	return "Enforcement resumed"
}

// ToggleEnforcementPaused flips the enforcement pause state and returns the new value.
func (d *Daemon) ToggleEnforcementPaused() (bool, error) {
	next := !d.EnforcementPaused()
	if err := d.SetEnforcementPaused(next); err != nil {
		return !next, err
	}
	return next, nil
}

func (d *Daemon) refreshEnforcementState(when time.Time) error {
	if d == nil {
		return nil
	}
	if d.store != nil {
		if err := d.applyWatchlist(d.store.Get()); err != nil {
			return err
		}
		if err := d.refreshResolvedNetworkState(when); err != nil {
			return err
		}
	}
	if d.EnforcementPaused() {
		return nil
	}
	if d.taintGraph == nil {
		return nil
	}
	for pid, proc := range d.taintGraph.State().LiveProcesses {
		d.syncExecutableNetworkPolicies(pid, proc.Executable, when)
		d.syncTaintedProcessNetworkPolicy(pid)
	}
	return nil
}

// loadWatchlist loads the watchlist from the store and applies it to the daemon.
func (d *Daemon) loadWatchlist() error {
	if d.store == nil {
		return nil
	}

	reloadWatchlistStart := time.Now()
	if err := d.store.Reload(); err != nil {
		return fmt.Errorf("reloading watchlist: %w", err)
	}
	d.debugf("store.Reload completed in %s", time.Since(reloadWatchlistStart))

	loadWatchlistStart := time.Now()
	wl := d.store.Get()
	d.debugf("store.Get completed in %s", time.Since(loadWatchlistStart))

	applyWatchlistStart := time.Now()
	err := d.applyWatchlist(wl)
	d.debugf("applyWatchlist completed in %s", time.Since(applyWatchlistStart))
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

func (d *Daemon) watchWatchlistLoop(ctx context.Context) {
	if d.store == nil {
		return
	}

	watchlistPath := d.store.Path()
	if watchlistPath == "" {
		return
	}

	dir := filepath.Dir(watchlistPath)
	target := filepath.Base(watchlistPath)

	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		log.Printf("warning: starting watchlist file watcher: %v", err)
		return
	}
	defer unix.Close(fd)

	if _, err := unix.InotifyAddWatch(fd, dir, unix.IN_CLOSE_WRITE|unix.IN_MOVED_TO|unix.IN_CREATE); err != nil {
		log.Printf("warning: watching watchlist directory %s: %v", dir, err)
		return
	}

	buf := make([]byte, 4096)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		n, err := unix.Read(fd, buf)
		if err != nil {
			switch {
			case errors.Is(err, unix.EINTR):
				continue
			case errors.Is(err, unix.EAGAIN):
				time.Sleep(10 * time.Millisecond)
				continue
			default:
				log.Printf("warning: reading watchlist file events: %v", err)
				return
			}
		}
		if n < unix.SizeofInotifyEvent {
			continue
		}

		for offset := 0; offset+unix.SizeofInotifyEvent <= n; {
			event := (*unix.InotifyEvent)(unsafe.Pointer(&buf[offset]))
			offset += unix.SizeofInotifyEvent

			nameLen := int(event.Len)
			if offset+nameLen > n {
				break
			}

			name := strings.TrimRight(string(buf[offset:offset+nameLen]), "\x00")
			offset += nameLen

			if name != target {
				continue
			}

			if err := d.loadWatchlist(); err != nil {
				log.Printf("warning: refreshing watchlist after file save: %v", err)
				continue
			}
			if d.server != nil {
				if err := d.server.BroadcastSettings(); err != nil {
					log.Printf("warning: broadcasting watchlist settings after file save: %v", err)
				}
			}
		}
	}
}

func (d *Daemon) triggerResolvedNetworkRefresh() {
	if d.resolvedNetworkRefreshCh == nil {
		return
	}
	select {
	case d.resolvedNetworkRefreshCh <- struct{}{}:
	default:
	}
}

func (d *Daemon) refreshResolvedNetworkLoop(ctx context.Context) {
	if !d.isResolvedNetworkPrimed() {
		if err := d.refreshResolvedNetworkState(time.Now()); err != nil {
			log.Printf("warning: refreshing resolved network state: %v", err)
		}
	}

	refreshCh := d.resolvedNetworkRefreshCh
	var (
		ticker   *time.Ticker
		tickerCh <-chan time.Time
	)
	if d.resolvedNetworkRefreshInterval > 0 {
		ticker = time.NewTicker(d.resolvedNetworkRefreshInterval)
		tickerCh = ticker.C
		defer ticker.Stop()
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-refreshCh:
		case <-tickerCh:
		}

		if err := d.refreshResolvedNetworkState(time.Now()); err != nil {
			log.Printf("warning: refreshing resolved network state: %v", err)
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
	entries, err := d.watcher.ResolveGlobs(collectFileWatchResources(wl))
	if err != nil {
		return fmt.Errorf("resolving globs: %w", err)
	}
	d.debugf("watcher.ResolveGlobs for persisted watchlist completed in %s", time.Since(resolvePersistedStart))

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
			d.debugf("watcher.ResolveGlobs for derived watchlist completed in %s", time.Since(resolveDerivedStart))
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

	// Only resource-centric network entries should seed the global watch caches.
	// Executable-centric network rules are enforced via executable policy maps and
	// should not cause unrelated processes to emit audit-only ALLOWED events.
	networkWatchResources := append([]string(nil), wl.NetworkDestinations()...)
	newNetworkWatchHosts := buildNetworkWatchHosts(networkWatchResources)
	newHostnameWatchPortsCache := resolveHostnameWatchPortLists(networkWatchResources)
	newHostnameWatchCache := resolveHostnameWatchEntries(networkWatchResources)
	newHostnamePortPolicyCache := d.resolveHostnamePortPolicies(wl)
	newHostnamePolicyCache := d.resolveHostnamePolicyTemplates(wl)
	oldHostnameWatchPortsCache := d.snapshotHostnameWatchPortsCache()
	oldHostnameWatchCache := d.snapshotHostnameWatchCache()
	oldHostnamePortPolicyCache := d.snapshotHostnamePortPolicyCache()
	oldHostnamePolicyCache := d.snapshotHostnamePolicyCache()
	if d.loader != nil {
		for host := range oldHostnameWatchPortsCache {
			if newPorts, ok := newHostnameWatchPortsCache[host]; ok && equalUint16Slices(oldHostnameWatchPortsCache[host], newPorts) {
				continue
			}
			if err := d.loader.DeleteHostnameWatchPorts(host); err != nil && !isMissingBPFMapKeyError(err) {
				return fmt.Errorf("removing hostname watch ports for %s: %w", host, err)
			}
		}
		for host, ports := range newHostnameWatchPortsCache {
			if oldPorts, ok := oldHostnameWatchPortsCache[host]; ok && equalUint16Slices(oldPorts, ports) {
				continue
			}
			if err := d.loader.SetHostnameWatchPorts(host, ports); err != nil {
				return fmt.Errorf("adding hostname watch ports for %s: %w", host, err)
			}
		}
		for key := range oldHostnameWatchCache {
			if _, ok := newHostnameWatchCache[key]; ok {
				continue
			}
			if err := d.loader.DeleteHostnameWatch(key.host, key.port); err != nil && !isMissingBPFMapKeyError(err) {
				return fmt.Errorf("removing hostname watch %s: %w", watchlist.FormatNetworkResource(key.host, key.port), err)
			}
		}
		for key := range newHostnameWatchCache {
			if _, ok := oldHostnameWatchCache[key]; ok {
				continue
			}
			if err := d.loader.SetHostnameWatch(key.host, key.port); err != nil {
				return fmt.Errorf("adding hostname watch %s: %w", watchlist.FormatNetworkResource(key.host, key.port), err)
			}
		}
		for key, entries := range oldHostnamePortPolicyCache {
			if newEntries, ok := newHostnamePortPolicyCache[key]; ok && equalHostPortDecisions(entries, newEntries) {
				continue
			}
			if err := d.loader.DeleteExecutableHostnamePortPolicies(key.dev, key.inode, key.host); err != nil && !isMissingBPFMapKeyError(err) {
				return fmt.Errorf("removing hostname port policy for %s: %w", key.host, err)
			}
		}
		for key, entries := range newHostnamePortPolicyCache {
			if oldEntries, ok := oldHostnamePortPolicyCache[key]; ok && equalHostPortDecisions(oldEntries, entries) {
				continue
			}
			if err := d.loader.SetExecutableHostnamePortPolicies(key.dev, key.inode, key.host, entries); err != nil {
				return fmt.Errorf("adding hostname port policy for %s: %w", key.host, err)
			}
		}
		for key, decision := range oldHostnamePolicyCache {
			if newDecision, ok := newHostnamePolicyCache[key]; ok && newDecision == decision {
				continue
			}
			if err := d.loader.DeleteExecutableHostnamePolicy(key.dev, key.inode, key.host, key.port); err != nil && !isMissingBPFMapKeyError(err) {
				return fmt.Errorf("removing hostname policy %s: %w", watchlist.FormatNetworkResource(key.host, key.port), err)
			}
		}
		for key, decision := range newHostnamePolicyCache {
			if oldDecision, ok := oldHostnamePolicyCache[key]; ok && oldDecision == decision {
				continue
			}
			if err := d.loader.SetExecutableHostnamePolicy(key.dev, key.inode, key.host, key.port, decision); err != nil {
				return fmt.Errorf("adding hostname policy %s: %w", watchlist.FormatNetworkResource(key.host, key.port), err)
			}
		}
	}

	networkWatchlistSig, err := networkWatchlistSignature(wl)
	if err != nil {
		return fmt.Errorf("serializing network watchlist state: %w", err)
	}

	d.inodeMu.Lock()
	d.inodeCache = newCache
	d.inodeMu.Unlock()
	d.networkWatchMu.Lock()
	d.networkWatchHosts = newNetworkWatchHosts
	d.hostnameWatchPortsCache = newHostnameWatchPortsCache
	d.hostnameWatchCache = newHostnameWatchCache
	d.hostnamePortPolicyCache = newHostnamePortPolicyCache
	d.hostnamePolicyCache = newHostnamePolicyCache
	d.networkWatchMu.Unlock()
	d.markPromptedNetworkResyncIfWatchlistChanged(networkWatchlistSig)

	if err := d.refreshResolvedNetworkState(time.Now()); err != nil {
		return fmt.Errorf("refreshing resolved network state: %w", err)
	}

	d.debugf("loaded %d sensitive paths from %s", len(entries), config.WatchlistPath(d.configDir))

	return nil
}

func collectNetworkWatchResources(wl watchlist.Watchlist) []string {
	resources := append([]string(nil), wl.NetworkDestinations()...)
	for _, entry := range wl.Executables {
		for _, r := range entry.Rules {
			if r.Type == "network" && r.IsEnabled() && !r.IsExpired() && r.Resource != "" {
				resources = append(resources, r.Resource)
			}
		}
	}
	return resources
}

func collectFileWatchResources(wl watchlist.Watchlist) []string {
	resources := append([]string(nil), wl.FilePaths()...)
	for _, entry := range wl.Executables {
		for _, r := range entry.Rules {
			if r.Type == "file" && r.IsEnabled() && !r.IsExpired() && r.Resource != "" {
				resources = append(resources, r.Resource)
			}
		}
	}
	return resources
}

func normalizeUniqueNetworkResources(resources []string) []string {
	seen := make(map[string]struct{}, len(resources))
	out := make([]string, 0, len(resources))
	for _, resource := range resources {
		normalized, ok := watchlist.NormalizeNetworkResource(resource)
		if !ok {
			continue
		}
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		out = append(out, normalized)
	}
	return out
}

type networkWatchlistSignaturePayload struct {
	Network     []networkWatchlistSignatureEntry `json:"network,omitempty"`
	Executables []networkWatchlistSignatureEntry `json:"executables,omitempty"`
}

type networkWatchlistSignatureEntry struct {
	Path        string                          `json:"path,omitempty"`
	Destination string                          `json:"destination,omitempty"`
	Rules       []networkWatchlistSignatureRule `json:"rules,omitempty"`
}

type networkWatchlistSignatureRule struct {
	Executable string     `json:"executable,omitempty"`
	Resource   string     `json:"resource,omitempty"`
	Type       string     `json:"type,omitempty"`
	Decision   string     `json:"decision,omitempty"`
	Order      int        `json:"order,omitempty"`
	Enabled    *bool      `json:"enabled,omitempty"`
	Expires    *time.Time `json:"expires,omitempty"`
}

func networkWatchlistSignature(wl watchlist.Watchlist) (string, error) {
	payload := networkWatchlistSignaturePayload{
		Network: make([]networkWatchlistSignatureEntry, 0, len(wl.Network)),
	}
	for _, entry := range wl.Network {
		sigEntry := networkWatchlistSignatureEntry{
			Destination: entry.Destination,
			Rules:       make([]networkWatchlistSignatureRule, 0, len(entry.Rules)),
		}
		for _, rule := range entry.Rules {
			sigEntry.Rules = append(sigEntry.Rules, networkWatchlistSignatureRule{
				Executable: rule.Executable,
				Resource:   rule.Resource,
				Type:       rule.Type,
				Decision:   rule.Decision,
				Order:      rule.Order,
				Enabled:    rule.Enabled,
				Expires:    rule.Expires,
			})
		}
		payload.Network = append(payload.Network, sigEntry)
	}
	for _, entry := range wl.Executables {
		sigEntry := networkWatchlistSignatureEntry{
			Path:  entry.Path,
			Rules: make([]networkWatchlistSignatureRule, 0, len(entry.Rules)),
		}
		for _, rule := range entry.Rules {
			if rule.Type != "network" {
				continue
			}
			sigEntry.Rules = append(sigEntry.Rules, networkWatchlistSignatureRule{
				Executable: rule.Executable,
				Resource:   rule.Resource,
				Type:       rule.Type,
				Decision:   rule.Decision,
				Order:      rule.Order,
				Enabled:    rule.Enabled,
				Expires:    rule.Expires,
			})
		}
		if len(sigEntry.Rules) == 0 {
			continue
		}
		payload.Executables = append(payload.Executables, sigEntry)
	}

	data, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func (d *Daemon) resolveFreshNetworkTargetsByResource(resources []string, when time.Time) map[string][]resolvedNetworkTarget {
	resources = normalizeUniqueNetworkResources(resources)
	targetsByResource := make(map[string][]resolvedNetworkTarget, len(resources))
	hostAddrs := make(map[string][]netip.Addr)

	for _, resource := range resources {
		host, port, ok := watchlist.ParseNetworkResource(resource)
		if !ok {
			continue
		}

		if family, ok := networkFamily(host); ok {
			targetsByResource[resource] = []resolvedNetworkTarget{{
				ip:     host,
				port:   port,
				family: family,
			}}
			continue
		}

		addrs, ok := hostAddrs[host]
		if !ok {
			addrs = d.seedResolveHostname(host, when)
			hostAddrs[host] = addrs
		}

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
		targetsByResource[resource] = targets
	}

	return targetsByResource
}

func resolveNetworkWatchEntriesFromTargets(targetsByResource map[string][]resolvedNetworkTarget) map[networkWatchCacheKey]struct{} {
	entries := make(map[networkWatchCacheKey]struct{})
	for resource, targets := range targetsByResource {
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

func filterResolvedNetworkTargets(targetsByResource map[string][]resolvedNetworkTarget, resources []string) map[string][]resolvedNetworkTarget {
	resources = normalizeUniqueNetworkResources(resources)
	filtered := make(map[string][]resolvedNetworkTarget, len(resources))
	for _, resource := range resources {
		if targets, ok := targetsByResource[resource]; ok {
			filtered[resource] = targets
		}
	}
	return filtered
}

func wildcardExecutableNetworkTargets(resource string) ([]resolvedNetworkTarget, bool) {
	resource, ok := watchlist.NormalizeNetworkResource(resource)
	if !ok {
		return nil, false
	}

	host, port, ok := watchlist.ParseNetworkResource(resource)
	if !ok || host != "*" {
		return nil, false
	}

	return []resolvedNetworkTarget{
		{family: syscall.AF_INET, port: port},
		{family: syscall.AF_INET6, port: port},
	}, true
}

func (d *Daemon) resolveExecutableNetworkPoliciesFromTargets(wl watchlist.Watchlist, targetsByResource map[string][]resolvedNetworkTarget) map[executableNetworkPolicyCacheKey]uint8 {
	if d.store == nil || d.EnforcementPaused() {
		return nil
	}

	policies := make(map[executableNetworkPolicyCacheKey]uint8)
	addPolicies := func(resource string, executable string, wildcard bool) {
		resource, ok := watchlist.NormalizeNetworkResource(resource)
		if !ok {
			return
		}

		targets := targetsByResource[resource]
		if len(targets) == 0 {
			if wildcardTargets, ok := wildcardExecutableNetworkTargets(resource); ok {
				targets = wildcardTargets
			} else {
				return
			}
		}

		lookupExecutable := executable
		var (
			dev   uint32
			inode uint64
		)
		if wildcard {
			lookupExecutable = "/__narc_wildcard__"
		} else {
			var ok bool
			lookupExecutable, ok = exactExecutablePath(executable)
			if !ok {
				return
			}
			dev, inode, ok = executableIdentity(lookupExecutable)
			if !ok {
				return
			}
		}

		rule, found := d.store.LookupRule(lookupExecutable, "network", resource)
		if !found {
			return
		}
		decision, ok := ruleDecisionValue(rule.Decision)
		if !ok {
			return
		}

		for _, target := range targets {
			policies[executableNetworkPolicyCacheKey{
				dev:    dev,
				inode:  inode,
				family: target.family,
				ip:     target.ip,
				port:   target.port,
			}] = decision
		}
	}

	for _, entry := range wl.Network {
		for _, rule := range entry.Rules {
			if !rule.IsEnabled() || rule.IsExpired() {
				continue
			}
			if rule.Executable == "*" {
				addPolicies(entry.Destination, rule.Executable, true)
				continue
			}
			if _, ok := exactExecutablePath(rule.Executable); ok {
				addPolicies(entry.Destination, rule.Executable, false)
			}
		}
	}

	for _, entry := range wl.Executables {
		for _, rule := range entry.Rules {
			if !rule.IsEnabled() || rule.IsExpired() || rule.Type != "network" {
				continue
			}
			if entry.Path == "*" {
				addPolicies(rule.Resource, entry.Path, true)
				continue
			}
			if _, ok := exactExecutablePath(entry.Path); ok {
				addPolicies(rule.Resource, entry.Path, false)
			}
		}
	}

	return policies
}

func (d *Daemon) refreshResolvedNetworkState(when time.Time) error {
	if d.store == nil {
		return nil
	}

	wl := d.store.Get()
	policyTargetsByResource := d.resolveFreshNetworkTargetsByResource(collectNetworkWatchResources(wl), when)
	newNetworkWatchCache := resolveNetworkWatchEntriesFromTargets(filterResolvedNetworkTargets(policyTargetsByResource, wl.NetworkDestinations()))
	newExecutableNetCache := d.resolveExecutableNetworkPoliciesFromTargets(wl, policyTargetsByResource)
	oldNetworkWatchCache := d.snapshotNetworkWatchCache()
	oldExecutableNetCache := d.snapshotExecutableNetworkPolicyCache()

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
		for key, decision := range oldExecutableNetCache {
			if newDecision, ok := newExecutableNetCache[key]; ok && newDecision == decision {
				continue
			}
			if err := d.loader.DeleteExecutableNetworkPolicy(key.dev, key.inode, key.family, key.ip, key.port); err != nil && !isMissingBPFMapKeyError(err) {
				return fmt.Errorf("removing executable network policy %s: %w", watchlist.FormatNetworkResource(key.ip, key.port), err)
			}
		}
		for key, decision := range newExecutableNetCache {
			if oldDecision, ok := oldExecutableNetCache[key]; ok && oldDecision == decision {
				continue
			}
			if err := d.loader.SetExecutableNetworkPolicy(key.dev, key.inode, key.family, key.ip, key.port, decision); err != nil {
				return fmt.Errorf("adding executable network policy %s: %w", watchlist.FormatNetworkResource(key.ip, key.port), err)
			}
		}
	}

	d.networkWatchMu.Lock()
	d.networkWatchCache = newNetworkWatchCache
	d.executableNetCache = newExecutableNetCache
	d.resolvedNetworkPrimed = true
	d.networkWatchMu.Unlock()

	if d.shouldResyncPromptedNetworkProcesses() {
		if err := d.resyncPromptedNetworkProcesses(when); err != nil {
			return err
		}
		d.clearPromptedNetworkResyncPending()
	}
	return nil
}

// applyRule is called by the API server when a prompt response has been
// given. It sets the corresponding BPF policy map entry.
func (d *Daemon) applyRule(r watchlist.Rule, e events.Event) {
	if d.loader == nil || d.EnforcementPaused() {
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
		d.recordPromptedNetworkProcess(e.PID, daemonExecutableForEvent(e))
		if r.Expires != nil {
			d.recordEphemeralPromptedNetworkPolicy(e.PID, daemonExecutableForEvent(e), targets, decision, *r.Expires)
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
	d.deletePromptedNetworkProcess(tgid)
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
	if d.loader == nil || d.taintGraph == nil || d.EnforcementPaused() {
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
	d.syncExecutableNetworkPoliciesMode(pid, executable, when, true)
}

func (d *Daemon) syncExecutableNetworkPoliciesResolved(pid uint32, executable string, when time.Time) {
	d.syncExecutableNetworkPoliciesMode(pid, executable, when, false)
}

func (d *Daemon) syncExecutableNetworkPoliciesMode(pid uint32, executable string, when time.Time, fresh bool) {
	if d.loader == nil || d.store == nil || d.EnforcementPaused() {
		return
	}

	wl := d.store.Get()
	resolveTargets := d.resolveNetworkPolicyTargets
	if fresh {
		resolveTargets = d.resolveNetworkPolicyTargetsFresh
	}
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
			for _, target := range resolveTargets(entry.Destination, when) {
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
			for _, target := range resolveTargets(r.Resource, when) {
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

	// Annotate hostname before decision logic so watchlist matching
	// can compare hostnames (e.g. "github.com:443") rather than raw IPs.
	d.annotateNetworkEventHostname(e, when)

	tainted := d.markNetworkEventTaint(e)
	resolved := d.resolveNetworkAccessDecision(e)
	if tainted && strings.EqualFold(e.Decision, "pending") {
		e.Decision = "denied"
	}
	if !tainted && strings.EqualFold(e.Decision, "pending") {
		e.Decision = resolved
		if strings.EqualFold(e.Decision, "allowed") {
			return false
		}
	}
	if !tainted && !strings.EqualFold(e.Decision, "pending") {
		switch {
		case strings.EqualFold(resolved, "denied"):
			e.Decision = "denied"
		}
	}

	return true
}

// resolveNetworkAccessDecision checks the watchlist for a matching network
// entry or rule and returns the appropriate decision. A watchlist entry with
// no rules still means the destination is watched and events should be logged.
func (d *Daemon) resolveNetworkAccessDecision(e *events.Event) string {
	if d.store == nil {
		return "allowed"
	}

	if d.EnforcementPaused() {
		for _, resourceValue := range networkDecisionResources(*e) {
			if d.store.HasNetworkEntry(resourceValue) {
				return "pending"
			}
		}
		return "allowed"
	}

	for _, resourceValue := range networkDecisionResources(*e) {
		rule, ok := d.store.LookupRule(e.Executable, "network", resourceValue)
		if ok {
			d.debugf("resolveNetworkAccessDecision matched rule exe=%s resource=%s decision=%s", e.Executable, resourceValue, rule.Decision)
			return ruleDecisionName(rule.Decision)
		}
	}

	for _, resourceValue := range networkDecisionResources(*e) {
		if d.store.HasNetworkEntry(resourceValue) {
			d.debugf("resolveNetworkAccessDecision matched watched entry exe=%s resource=%s without rule", e.Executable, resourceValue)
			return "pending"
		}
	}

	d.debugf("resolveNetworkAccessDecision default-allowed exe=%s resources=%v", e.Executable, networkDecisionResources(*e))
	return "allowed"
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

	if d.EnforcementPaused() {
		if d.store.HasFileEntry(e.FilePath) {
			return e
		}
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
			d.logLiveEvent(recorded)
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
			d.debugf("network event dropped by prepareNetworkEvent pid=%d dst=%s", e.PID, networkEventLogDestination(e))
			continue
		}
		d.debugf("network event pid=%d exe=%s dst=%s decision=%s", e.PID, e.Executable, networkEventLogDestination(e), e.Decision)
		d.annotateDeniedEventReview(&e, when)
		recorded, ok := d.processor.RecordEvent(e)
		if ok {
			d.debugf("network event recorded id=%s pid=%d dst=%s decision=%s", recorded.ID, recorded.PID, networkEventLogDestination(recorded), recorded.Decision)
			d.logLiveEvent(recorded)
			d.server.Hub().BroadcastTyped("event", recorded)
		} else {
			d.debugf("network event deduplicated pid=%d dst=%s decision=%s", e.PID, networkEventLogDestination(e), e.Decision)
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

		if len(record.RawSample) < 302 {
			continue
		}

		lookup := parseDNSLookupEvent(record.RawSample)
		when := time.Now()
		addrs := make([]netip.Addr, 0, 1)
		if lookup.Address.IsValid() {
			addrs = append(addrs, lookup.Address)
		} else {
			addrs = d.freshResolveHostname(lookup.Host, when)
			if len(addrs) == 0 {
				continue
			}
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
			d.logLiveEvent(recorded)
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

		wl := d.store.Get()
		d.prepopulateFilePoliciesForExecutable(pidTgid, exe, wl)

		d.syncExecutableNetworkPolicies(pid, exe, when)
		d.syncTaintedProcessNetworkPolicy(pid)
	}
}

func (d *Daemon) prepopulateFilePoliciesForExecutable(pidTgid uint64, executable string, wl watchlist.Watchlist) {
	if d.loader == nil || d.EnforcementPaused() {
		return
	}

	applyRule := func(resourcePattern, decisionName string) {
		var decision uint8
		switch decisionName {
		case "allow":
			decision = bpf.DecisionAllow
		case "deny":
			decision = bpf.DecisionDeny
		default:
			return
		}

		d.inodeMu.RLock()
		defer d.inodeMu.RUnlock()
		for k, p := range d.inodeCache {
			if !watchlist.MatchesPath(resourcePattern, p) {
				continue
			}
			if err := d.loader.SetPolicy(pidTgid, k.dev, k.inode, decision); err != nil {
				log.Printf("warning: pre-populating policy for pid %d: %v", pidTgid>>32, err)
			}
		}
	}

	for _, entry := range wl.Files {
		for _, r := range entry.Rules {
			if !r.IsEnabled() || r.IsExpired() {
				continue
			}
			if !watchlist.MatchesExecutable(r.Executable, executable) {
				continue
			}
			applyRule(entry.Path, r.Decision)
		}
	}

	for _, entry := range wl.Executables {
		if !watchlist.MatchesExecutable(entry.Path, executable) {
			continue
		}
		for _, r := range entry.Rules {
			if !r.IsEnabled() || r.IsExpired() {
				continue
			}
			if r.Type != "file" || r.Resource == "" {
				continue
			}
			applyRule(r.Resource, r.Decision)
		}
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
	PID     uint32
	TGID    uint32
	UID     uint32
	Host    string
	Comm    string
	Address netip.Addr
}

func parseDNSLookupEvent(data []byte) dnsLookupEvent {
	r := bytes.NewReader(data)
	var pid, tgid, uid uint32
	var family uint16
	addrBytes := make([]byte, 16)
	hostBytes := make([]byte, 256)
	commBytes := make([]byte, 16)

	binary.Read(r, nativeEndian, &pid)
	binary.Read(r, nativeEndian, &tgid)
	binary.Read(r, nativeEndian, &uid)
	binary.Read(r, nativeEndian, &family)
	r.Read(addrBytes)
	r.Read(hostBytes)
	r.Read(commBytes)

	addr := netip.Addr{}
	switch family {
	case 2:
		if parsed, ok := netip.AddrFromSlice(addrBytes[:4]); ok {
			addr = parsed.Unmap()
		}
	case 10:
		if parsed, ok := netip.AddrFromSlice(addrBytes[:16]); ok {
			addr = parsed.Unmap()
		}
	}

	return dnsLookupEvent{
		PID:     pid,
		TGID:    tgid,
		UID:     uid,
		Host:    nullTermString(hostBytes),
		Comm:    nullTermString(commBytes),
		Address: addr,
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
	if d.EnforcementPaused() {
		return
	}
	d.syncObservedExecutablePolicies(host, addrs)
	if pid != 0 {
		d.syncDNSLookupPolicies(pid, host, addrs, when)
	}
}

// syncDNSLookupPolicies sets per-PID network policies for a process that just
// resolved a watched hostname. This closes the race where the exec event
// hasn't been processed yet but the process is about to connect.
func (d *Daemon) syncDNSLookupPolicies(pid uint32, host string, addrs []netip.Addr, when time.Time) {
	if d.loader == nil || d.store == nil || d.EnforcementPaused() {
		return
	}

	host = normalizeObservedHostname(host)
	if host == "" {
		return
	}

	exe := procutil.ResolveExecutable(pid, "")
	wl := d.store.Get()

	for _, entry := range wl.Network {
		entryHost, entryPort, ok := watchlist.ParseNetworkResource(entry.Destination)
		if !ok {
			continue
		}
		if normalizeObservedHostname(entryHost) != host {
			continue
		}
		for _, r := range entry.Rules {
			if !r.IsEnabled() || r.IsExpired() {
				continue
			}
			if !watchlist.MatchesExecutable(r.Executable, exe) {
				continue
			}
			decision := bpf.DecisionAllow
			if r.Decision == "deny" {
				decision = bpf.DecisionDeny
			}
			for _, addr := range addrs {
				family, ok := networkFamily(addr.String())
				if !ok {
					continue
				}
				if err := d.loader.SetNetworkPolicy(pid, family, addr.String(), entryPort, decision); err != nil {
					log.Printf("warning: setting DNS-triggered network policy for pid %d: %v", pid, err)
				}
			}
		}
	}

	for _, entry := range wl.Executables {
		executable, ok := exactExecutablePath(entry.Path)
		if !ok || executable != exe {
			continue
		}
		for _, r := range entry.Rules {
			if !r.IsEnabled() || r.IsExpired() || r.Type != "network" {
				continue
			}
			entryHost, entryPort, ok := watchlist.ParseNetworkResource(r.Resource)
			if !ok || normalizeObservedHostname(entryHost) != host {
				continue
			}
			decision := bpf.DecisionAllow
			if r.Decision == "deny" {
				decision = bpf.DecisionDeny
			}
			for _, addr := range addrs {
				family, ok := networkFamily(addr.String())
				if !ok {
					continue
				}
				if err := d.loader.SetNetworkPolicy(pid, family, addr.String(), entryPort, decision); err != nil {
					log.Printf("warning: setting DNS-triggered executable network policy for pid %d: %v", pid, err)
				}
			}
		}
	}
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

// freshResolveHostname always performs a live DNS lookup, bypassing the cache.
// This is used when processing DNS lookup events so that newly resolved IPs
// (from CDN round-robin, etc.) are captured and added to the BPF watch map.
func (d *Daemon) freshResolveHostname(host string, when time.Time) []netip.Addr {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil
	}
	if parsed, err := netip.ParseAddr(host); err == nil && parsed.IsValid() {
		return []netip.Addr{parsed.Unmap()}
	}
	if d.dnsResolver == nil {
		return nil
	}

	const maxResolveAttempts = 4
	merged := make([]netip.Addr, 0, 4)
	seen := make(map[netip.Addr]struct{}, 4)
	for attempt := 0; attempt < maxResolveAttempts; attempt++ {
		addrs, err := d.dnsResolver.LookupNetIP(context.Background(), "ip", host)
		if err != nil || len(addrs) == 0 {
			if len(merged) == 0 {
				continue
			}
			break
		}

		added := 0
		for _, addr := range addrs {
			addr = addr.Unmap()
			if !addr.IsValid() {
				continue
			}
			if _, ok := seen[addr]; ok {
				continue
			}
			seen[addr] = struct{}{}
			merged = append(merged, addr)
			added++
		}
		if added == 0 && len(merged) > 0 {
			break
		}
	}
	if len(merged) == 0 {
		return nil
	}
	cache := d.ensureHostnameLookupCache()
	cache.StoreLookup(0, host, merged, when)
	return cache.LookupHost(host, when)
}

func (d *Daemon) seedResolveHostname(host string, when time.Time) []netip.Addr {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil
	}
	if parsed, err := netip.ParseAddr(host); err == nil && parsed.IsValid() {
		return []netip.Addr{parsed.Unmap()}
	}
	if len(d.seedResolvers) == 0 {
		return d.freshResolveHostname(host, when)
	}

	const seedResolveRounds = 4
	merged := make([]netip.Addr, 0, 8)
	seen := make(map[netip.Addr]struct{}, 8)
	for round := 0; round < seedResolveRounds; round++ {
		for _, resolver := range d.seedResolvers {
			if resolver == nil {
				continue
			}
			addrs, err := resolver.LookupNetIP(context.Background(), "ip", host)
			if err != nil || len(addrs) == 0 {
				continue
			}
			for _, addr := range addrs {
				addr = addr.Unmap()
				if !addr.IsValid() {
					continue
				}
				if _, ok := seen[addr]; ok {
					continue
				}
				seen[addr] = struct{}{}
				merged = append(merged, addr)
			}
		}
	}
	if len(merged) == 0 {
		return nil
	}
	cache := d.ensureHostnameLookupCache()
	cache.StoreLookup(0, host, merged, when)
	return cache.LookupHost(host, when)
}

func (d *Daemon) annotateNetworkEventHostname(e *events.Event, when time.Time) {
	if e == nil || e.DestinationIP == "" {
		return
	}
	host, ok := d.ensureHostnameLookupCache().MatchProcessIP(e.PID, e.DestinationIP, when)
	if !ok && d.store != nil {
		if matched := d.matchWatchlistHostnameByIP(e.DestinationIP, e.DestinationPort, when); matched != "" {
			d.debugf("annotateNetworkEventHostname matched watched host %s for ip=%s port=%d pid=%d via watchlist fallback", matched, e.DestinationIP, e.DestinationPort, e.PID)
			host = matched
			ok = true
			if addr, err := netip.ParseAddr(e.DestinationIP); err == nil && addr.IsValid() {
				d.observeHostnameLookup(e.PID, host, []netip.Addr{addr.Unmap()}, when)
			}
		}
	}
	if !ok {
		return
	}
	e.DestinationHost = host
}

// matchWatchlistHostnameByIP resolves each watched network hostname and checks
// whether any of its addresses match the given IP. If forward resolution fails
// (e.g. because the process used a different DNS resolver), it falls back to
// reverse DNS and checks whether any PTR record is a subdomain of a watched host.
func (d *Daemon) matchWatchlistHostnameByIP(ip string, port uint16, when time.Time) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	addr = addr.Unmap()

	wl := d.store.Get()

	// Collect hostname-based watchlist entries for this port.
	type watchedHost struct {
		host string
	}
	var hosts []watchedHost
	for _, entry := range wl.Network {
		host, entryPort, ok := watchlist.ParseNetworkResource(entry.Destination)
		if !ok || (entryPort != 0 && entryPort != port) {
			continue
		}
		if net.ParseIP(host) != nil {
			continue
		}
		hosts = append(hosts, watchedHost{host})
	}
	if len(hosts) == 0 {
		return ""
	}

	// Try forward resolution first.
	for _, wh := range hosts {
		addrs := d.freshResolveHostname(wh.host, when)
		for _, a := range addrs {
			if a == addr {
				return wh.host
			}
		}
	}

	// Fall back to reverse DNS: check if any PTR name matches or is a
	// subdomain of a watched hostname (e.g. "lb-1-2-3-4.github.com" matches "github.com").
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	for _, name := range names {
		name = strings.TrimSuffix(strings.ToLower(name), ".")
		for _, wh := range hosts {
			if name == wh.host || strings.HasSuffix(name, "."+wh.host) {
				// Cache the mapping so future events for this IP are fast.
				d.ensureHostnameLookupCache().StoreLookup(0, wh.host, []netip.Addr{addr}, when)
				return wh.host
			}
		}
	}

	return ""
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
	return d.resolveNetworkPolicyTargetsMode(resource, when, false)
}

func (d *Daemon) resolveNetworkPolicyTargetsFresh(resource string, when time.Time) []resolvedNetworkTarget {
	return d.resolveNetworkPolicyTargetsMode(resource, when, true)
}

func (d *Daemon) resolveNetworkPolicyTargetsMode(resource string, when time.Time, fresh bool) []resolvedNetworkTarget {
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

	var addrs []netip.Addr
	if fresh {
		addrs = d.seedResolveHostname(host, when)
	} else {
		addrs = d.resolveObservedHostname(host, when)
	}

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

func networkDecisionResources(e events.Event) []string {
	seen := make(map[string]struct{}, 2)
	var resources []string
	add := func(host string, port uint16) {
		host = strings.TrimSpace(host)
		if host == "" {
			return
		}
		resource := watchlist.FormatNetworkResource(host, port)
		if _, ok := seen[resource]; ok {
			return
		}
		seen[resource] = struct{}{}
		resources = append(resources, resource)
	}

	add(e.DestinationIP, e.DestinationPort)
	add(e.DestinationHost, e.DestinationPort)
	return resources
}

func networkEventLogDestination(e events.Event) string {
	host := strings.TrimSpace(e.DestinationHost)
	if host == "" {
		return watchlist.FormatNetworkResource(e.DestinationIP, e.DestinationPort)
	}

	resource := watchlist.FormatNetworkResource(host, e.DestinationPort)
	ip := strings.TrimSpace(e.DestinationIP)
	if ip == "" || strings.EqualFold(host, ip) {
		return resource
	}

	return fmt.Sprintf("%s (%s)", resource, ip)
}

func (d *Daemon) resolveNetworkWatchEntries(resources []string, when time.Time, fresh bool) map[networkWatchCacheKey]struct{} {
	entries := make(map[networkWatchCacheKey]struct{})
	for _, resource := range resources {
		normalized, ok := watchlist.NormalizeNetworkResource(resource)
		if !ok {
			log.Printf("warning: ignoring invalid network watchlist entry %q", resource)
			continue
		}
		targets := d.resolveNetworkPolicyTargetsMode(normalized, when, fresh)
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

func (d *Daemon) snapshotHostnameWatchCache() map[hostnameTemplateCacheKey]struct{} {
	d.networkWatchMu.RLock()
	defer d.networkWatchMu.RUnlock()

	out := make(map[hostnameTemplateCacheKey]struct{}, len(d.hostnameWatchCache))
	for key := range d.hostnameWatchCache {
		out[key] = struct{}{}
	}
	return out
}

func (d *Daemon) snapshotHostnamePolicyCache() map[hostnamePolicyTemplateCacheKey]uint8 {
	d.networkWatchMu.RLock()
	defer d.networkWatchMu.RUnlock()

	out := make(map[hostnamePolicyTemplateCacheKey]uint8, len(d.hostnamePolicyCache))
	for key, value := range d.hostnamePolicyCache {
		out[key] = value
	}
	return out
}

func (d *Daemon) snapshotHostnameWatchPortsCache() map[string][]uint16 {
	d.networkWatchMu.RLock()
	defer d.networkWatchMu.RUnlock()

	out := make(map[string][]uint16, len(d.hostnameWatchPortsCache))
	for host, ports := range d.hostnameWatchPortsCache {
		out[host] = append([]uint16(nil), ports...)
	}
	return out
}

func (d *Daemon) snapshotHostnamePortPolicyCache() map[hostnamePolicyPortsCacheKey][]bpf.HostPortDecision {
	d.networkWatchMu.RLock()
	defer d.networkWatchMu.RUnlock()

	out := make(map[hostnamePolicyPortsCacheKey][]bpf.HostPortDecision, len(d.hostnamePortPolicyCache))
	for key, entries := range d.hostnamePortPolicyCache {
		out[key] = append([]bpf.HostPortDecision(nil), entries...)
	}
	return out
}

func (d *Daemon) snapshotExecutableNetworkPolicyCache() map[executableNetworkPolicyCacheKey]uint8 {
	d.networkWatchMu.RLock()
	defer d.networkWatchMu.RUnlock()

	out := make(map[executableNetworkPolicyCacheKey]uint8, len(d.executableNetCache))
	for key, value := range d.executableNetCache {
		out[key] = value
	}
	return out
}

func (d *Daemon) isResolvedNetworkPrimed() bool {
	d.networkWatchMu.RLock()
	defer d.networkWatchMu.RUnlock()
	return d.resolvedNetworkPrimed
}

func copyResolvedNetworkTargets(targets []resolvedNetworkTarget) []resolvedNetworkTarget {
	if len(targets) == 0 {
		return nil
	}
	out := make([]resolvedNetworkTarget, len(targets))
	copy(out, targets)
	return out
}

func (d *Daemon) recordPromptedNetworkProcess(pid uint32, executable string) {
	if pid == 0 {
		return
	}
	d.promptedNetworkMu.Lock()
	defer d.promptedNetworkMu.Unlock()
	if d.promptedNetworkProcesses == nil {
		d.promptedNetworkProcesses = make(map[uint32]promptedNetworkProcessState)
	}
	state := d.promptedNetworkProcesses[pid]
	if executable != "" {
		state.executable = executable
	}
	d.promptedNetworkProcesses[pid] = state
}

func (d *Daemon) recordEphemeralPromptedNetworkPolicy(pid uint32, executable string, targets []resolvedNetworkTarget, decision uint8, expires time.Time) {
	if pid == 0 || expires.IsZero() || len(targets) == 0 {
		return
	}
	d.promptedNetworkMu.Lock()
	defer d.promptedNetworkMu.Unlock()
	if d.promptedNetworkProcesses == nil {
		d.promptedNetworkProcesses = make(map[uint32]promptedNetworkProcessState)
	}
	state := d.promptedNetworkProcesses[pid]
	if executable != "" {
		state.executable = executable
	}
	state.ephemeralPolicies = append(state.ephemeralPolicies, ephemeralPromptedNetworkPolicy{
		decision: decision,
		expires:  expires,
		targets:  copyResolvedNetworkTargets(targets),
	})
	d.promptedNetworkProcesses[pid] = state
}

func (d *Daemon) deletePromptedNetworkProcess(pid uint32) {
	if pid == 0 {
		return
	}
	d.promptedNetworkMu.Lock()
	defer d.promptedNetworkMu.Unlock()
	delete(d.promptedNetworkProcesses, pid)
}

func (d *Daemon) snapshotPromptedNetworkProcesses() map[uint32]promptedNetworkProcessState {
	d.promptedNetworkMu.RLock()
	defer d.promptedNetworkMu.RUnlock()

	out := make(map[uint32]promptedNetworkProcessState, len(d.promptedNetworkProcesses))
	for pid, state := range d.promptedNetworkProcesses {
		copied := promptedNetworkProcessState{executable: state.executable}
		if len(state.ephemeralPolicies) > 0 {
			copied.ephemeralPolicies = make([]ephemeralPromptedNetworkPolicy, len(state.ephemeralPolicies))
			for i, policy := range state.ephemeralPolicies {
				copied.ephemeralPolicies[i] = ephemeralPromptedNetworkPolicy{
					decision: policy.decision,
					expires:  policy.expires,
					targets:  copyResolvedNetworkTargets(policy.targets),
				}
			}
		}
		out[pid] = copied
	}
	return out
}

func (d *Daemon) markPromptedNetworkResyncIfWatchlistChanged(sig string) {
	d.promptedNetworkMu.Lock()
	defer d.promptedNetworkMu.Unlock()
	if d.networkWatchlistSig != "" && d.networkWatchlistSig != sig {
		d.networkResyncPending = true
	}
	d.networkWatchlistSig = sig
}

func (d *Daemon) shouldResyncPromptedNetworkProcesses() bool {
	d.promptedNetworkMu.RLock()
	defer d.promptedNetworkMu.RUnlock()
	return d.networkResyncPending && len(d.promptedNetworkProcesses) > 0
}

func (d *Daemon) clearPromptedNetworkResyncPending() {
	d.promptedNetworkMu.Lock()
	defer d.promptedNetworkMu.Unlock()
	d.networkResyncPending = false
}

func (d *Daemon) resyncPromptedNetworkProcesses(when time.Time) error {
	if d.loader == nil {
		return nil
	}

	for pid, state := range d.snapshotPromptedNetworkProcesses() {
		if !processExists(pid) {
			d.deletePromptedNetworkProcess(pid)
			continue
		}
		if err := d.loader.DeleteNetworkPoliciesForPID(pid); err != nil {
			return fmt.Errorf("clearing prompted network policies for pid %d: %w", pid, err)
		}
		if state.executable != "" {
			d.syncExecutableNetworkPoliciesResolved(pid, state.executable, when)
		}
		d.syncTaintedProcessNetworkPolicy(pid)

		keptPolicies := d.reapplyEphemeralPromptedNetworkPolicies(pid, state.ephemeralPolicies, when)
		d.promptedNetworkMu.Lock()
		updated := d.promptedNetworkProcesses[pid]
		updated.executable = state.executable
		updated.ephemeralPolicies = keptPolicies
		d.promptedNetworkProcesses[pid] = updated
		d.promptedNetworkMu.Unlock()
	}

	return nil
}

func (d *Daemon) reapplyEphemeralPromptedNetworkPolicies(pid uint32, policies []ephemeralPromptedNetworkPolicy, when time.Time) []ephemeralPromptedNetworkPolicy {
	if d.loader == nil || len(policies) == 0 {
		return nil
	}

	kept := make([]ephemeralPromptedNetworkPolicy, 0, len(policies))
	for _, policy := range policies {
		if policy.expires.Before(when) {
			continue
		}
		for _, target := range policy.targets {
			if err := d.loader.SetNetworkPolicy(pid, target.family, target.ip, target.port, policy.decision); err != nil {
				log.Printf("warning: reapplying prompted network policy for pid %d: %v", pid, err)
			}
		}
		kept = append(kept, ephemeralPromptedNetworkPolicy{
			decision: policy.decision,
			expires:  policy.expires,
			targets:  copyResolvedNetworkTargets(policy.targets),
		})
	}
	return kept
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

func equalUint16Slices(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalHostPortDecisions(a, b []bpf.HostPortDecision) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func resolveHostnameWatchPortLists(resources []string) map[string][]uint16 {
	grouped := make(map[string]map[uint16]struct{})
	for _, resource := range resources {
		host, port, ok := exactHostnameResource(resource)
		if !ok {
			continue
		}
		if _, ok := grouped[host]; !ok {
			grouped[host] = make(map[uint16]struct{})
		}
		grouped[host][port] = struct{}{}
	}

	out := make(map[string][]uint16, len(grouped))
	for host, ports := range grouped {
		sortedPorts := make([]uint16, 0, len(ports))
		for port := range ports {
			sortedPorts = append(sortedPorts, port)
		}
		sort.Slice(sortedPorts, func(i, j int) bool { return sortedPorts[i] < sortedPorts[j] })
		out[host] = sortedPorts
	}
	return out
}

func resolveHostnameWatchEntries(resources []string) map[hostnameTemplateCacheKey]struct{} {
	entries := make(map[hostnameTemplateCacheKey]struct{})
	for _, resource := range resources {
		host, port, ok := exactHostnameResource(resource)
		if !ok {
			continue
		}
		entries[hostnameTemplateCacheKey{host: host, port: port}] = struct{}{}
	}
	return entries
}

func exactHostnameResource(resource string) (string, uint16, bool) {
	normalized, ok := watchlist.NormalizeNetworkResource(resource)
	if !ok {
		return "", 0, false
	}
	host, port, ok := watchlist.ParseNetworkResource(normalized)
	if !ok {
		return "", 0, false
	}
	if net.ParseIP(host) != nil {
		return "", 0, false
	}
	host = normalizeObservedHostname(host)
	if host == "" {
		return "", 0, false
	}
	return host, port, true
}

func ruleDecisionValue(decision string) (uint8, bool) {
	switch decision {
	case "allow":
		return bpf.DecisionAllow, true
	case "deny":
		return bpf.DecisionDeny, true
	default:
		return 0, false
	}
}

func ruleDecisionNameFromValue(decision uint8) string {
	switch decision {
	case bpf.DecisionAllow:
		return "allow"
	case bpf.DecisionDeny:
		return "deny"
	default:
		return "pending"
	}
}

func exactExecutablePath(pattern string) (string, bool) {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" || pattern == "*" {
		return "", false
	}
	if strings.HasPrefix(pattern, "~") {
		pattern = userctx.RealHomeDir() + pattern[1:]
	}
	if strings.ContainsAny(pattern, "*?[") {
		return "", false
	}
	return pattern, true
}

func executableIdentity(path string) (uint32, uint64, bool) {
	manager := watchlist.NewManager(userctx.RealHomeDir())
	entries, err := manager.ResolveGlobs([]string{path})
	if err == nil && len(entries) > 0 {
		return entries[0].Dev, entries[0].Inode, true
	}

	info, err := os.Stat(path)
	if err != nil {
		return 0, 0, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return uint32(stat.Dev), stat.Ino, true
}

func (d *Daemon) resolveHostnamePortPolicies(wl watchlist.Watchlist) map[hostnamePolicyPortsCacheKey][]bpf.HostPortDecision {
	if d.store == nil || d.EnforcementPaused() {
		return nil
	}

	candidates := make(map[string]map[string]struct{})
	wildcards := make(map[string]struct{})
	addCandidate := func(resource, executable string) {
		if _, ok := candidates[resource]; !ok {
			candidates[resource] = make(map[string]struct{})
		}
		candidates[resource][executable] = struct{}{}
	}

	for _, entry := range wl.Network {
		host, port, ok := exactHostnameResource(entry.Destination)
		if !ok {
			continue
		}
		resource := watchlist.FormatNetworkResource(host, port)
		for _, rule := range entry.Rules {
			if !rule.IsEnabled() || rule.IsExpired() {
				continue
			}
			if rule.Executable == "*" {
				wildcards[resource] = struct{}{}
				continue
			}
			executable, ok := exactExecutablePath(rule.Executable)
			if ok {
				addCandidate(resource, executable)
			}
		}
	}

	for _, entry := range wl.Executables {
		for _, rule := range entry.Rules {
			if !rule.IsEnabled() || rule.IsExpired() || rule.Type != "network" {
				continue
			}
			host, port, ok := exactHostnameResource(rule.Resource)
			if !ok {
				continue
			}
			resource := watchlist.FormatNetworkResource(host, port)
			if entry.Path == "*" {
				wildcards[resource] = struct{}{}
				continue
			}
			executable, ok := exactExecutablePath(entry.Path)
			if ok {
				addCandidate(resource, executable)
			}
		}
	}

	grouped := make(map[hostnamePolicyPortsCacheKey]map[uint16]uint8)
	addPolicy := func(host string, port uint16, dev uint32, inode uint64, decision uint8) {
		key := hostnamePolicyPortsCacheKey{
			host:  host,
			dev:   dev,
			inode: inode,
		}
		if _, ok := grouped[key]; !ok {
			grouped[key] = make(map[uint16]uint8)
		}
		grouped[key][port] = decision
	}

	for resource, executables := range candidates {
		host, port, ok := watchlist.ParseNetworkResource(resource)
		if !ok {
			continue
		}
		for executable := range executables {
			rule, found := d.store.LookupRule(executable, "network", resource)
			if !found {
				continue
			}
			decision, ok := ruleDecisionValue(rule.Decision)
			if !ok {
				continue
			}
			dev, inode, ok := executableIdentity(executable)
			if !ok {
				continue
			}
			addPolicy(host, port, dev, inode, decision)
		}
	}

	for resource := range wildcards {
		host, port, ok := watchlist.ParseNetworkResource(resource)
		if !ok {
			continue
		}
		rule, found := d.store.LookupRule("/__narc_wildcard__", "network", resource)
		if !found {
			continue
		}
		decision, ok := ruleDecisionValue(rule.Decision)
		if !ok {
			continue
		}
		addPolicy(host, port, 0, 0, decision)
	}

	templates := make(map[hostnamePolicyPortsCacheKey][]bpf.HostPortDecision, len(grouped))
	for key, ports := range grouped {
		entries := make([]bpf.HostPortDecision, 0, len(ports))
		for port, decision := range ports {
			entries = append(entries, bpf.HostPortDecision{Port: port, Decision: decision})
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Port < entries[j].Port })
		templates[key] = entries
	}

	return templates
}

func (d *Daemon) resolveHostnamePolicyTemplates(wl watchlist.Watchlist) map[hostnamePolicyTemplateCacheKey]uint8 {
	grouped := d.resolveHostnamePortPolicies(wl)
	if len(grouped) == 0 {
		return nil
	}

	templates := make(map[hostnamePolicyTemplateCacheKey]uint8)
	for key, entries := range grouped {
		for _, entry := range entries {
			templates[hostnamePolicyTemplateCacheKey{
				host:  key.host,
				port:  entry.Port,
				dev:   key.dev,
				inode: key.inode,
			}] = entry.Decision
			if key.dev == 0 && key.inode == 0 {
				d.debugf("resolved wildcard hostname policy template host=%s port=%d decision=%s", key.host, entry.Port, ruleDecisionNameFromValue(entry.Decision))
				continue
			}
			d.debugf("resolved hostname policy template host=%s port=%d dev=%d inode=%d decision=%s", key.host, entry.Port, key.dev, key.inode, ruleDecisionNameFromValue(entry.Decision))
		}
	}
	return templates
}

func (d *Daemon) resolveExecutableNetworkPolicies(wl watchlist.Watchlist, when time.Time) map[executableNetworkPolicyCacheKey]uint8 {
	if d.store == nil {
		return nil
	}

	policies := make(map[executableNetworkPolicyCacheKey]uint8)
	addPolicies := func(resource string, executable string, wildcard bool) {
		resource, ok := watchlist.NormalizeNetworkResource(resource)
		if !ok {
			return
		}

		lookupExecutable := executable
		var (
			dev   uint32
			inode uint64
		)
		if wildcard {
			lookupExecutable = "/__narc_wildcard__"
		} else {
			var ok bool
			lookupExecutable, ok = exactExecutablePath(executable)
			if !ok {
				return
			}
			dev, inode, ok = executableIdentity(lookupExecutable)
			if !ok {
				return
			}
		}

		rule, found := d.store.LookupRule(lookupExecutable, "network", resource)
		if !found {
			return
		}
		decision, ok := ruleDecisionValue(rule.Decision)
		if !ok {
			return
		}

		targets := d.resolveNetworkPolicyTargetsFresh(resource, when)
		if len(targets) == 0 {
			if wildcardTargets, ok := wildcardExecutableNetworkTargets(resource); ok {
				targets = wildcardTargets
			} else {
				return
			}
		}

		for _, target := range targets {
			policies[executableNetworkPolicyCacheKey{
				dev:    dev,
				inode:  inode,
				family: target.family,
				ip:     target.ip,
				port:   target.port,
			}] = decision
		}
	}

	for _, entry := range wl.Network {
		for _, rule := range entry.Rules {
			if !rule.IsEnabled() || rule.IsExpired() {
				continue
			}
			if rule.Executable == "*" {
				addPolicies(entry.Destination, rule.Executable, true)
				continue
			}
			if _, ok := exactExecutablePath(rule.Executable); ok {
				addPolicies(entry.Destination, rule.Executable, false)
			}
		}
	}

	for _, entry := range wl.Executables {
		for _, rule := range entry.Rules {
			if !rule.IsEnabled() || rule.IsExpired() || rule.Type != "network" {
				continue
			}
			if entry.Path == "*" {
				addPolicies(rule.Resource, entry.Path, true)
				continue
			}
			if _, ok := exactExecutablePath(entry.Path); ok {
				addPolicies(rule.Resource, entry.Path, false)
			}
		}
	}

	return policies
}

func (d *Daemon) syncObservedExecutablePolicies(host string, addrs []netip.Addr) {
	if d.loader == nil || d.store == nil || d.EnforcementPaused() {
		return
	}

	host = normalizeObservedHostname(host)
	addrs = normalizeLookupAddrs(addrs)
	if host == "" || len(addrs) == 0 {
		return
	}

	wl := d.store.Get()
	applyPolicies := func(resource string, executable string, wildcard bool) {
		entryHost, entryPort, ok := watchlist.ParseNetworkResource(resource)
		if !ok || normalizeObservedHostname(entryHost) != host {
			return
		}

		lookupExecutable := executable
		var (
			dev   uint32
			inode uint64
		)
		if wildcard {
			lookupExecutable = "/__narc_wildcard__"
		} else {
			var ok bool
			lookupExecutable, ok = exactExecutablePath(executable)
			if !ok {
				return
			}
			dev, inode, ok = executableIdentity(lookupExecutable)
			if !ok {
				return
			}
		}

		rule, found := d.store.LookupRule(lookupExecutable, "network", watchlist.FormatNetworkResource(host, entryPort))
		if !found {
			return
		}
		decision, ok := ruleDecisionValue(rule.Decision)
		if !ok {
			return
		}

		var added []executableNetworkPolicyCacheKey
		for _, addr := range addrs {
			family, ok := networkFamily(addr.String())
			if !ok {
				continue
			}
			key := executableNetworkPolicyCacheKey{
				dev:    dev,
				inode:  inode,
				family: family,
				ip:     addr.String(),
				port:   entryPort,
			}
			if err := d.loader.SetExecutableNetworkPolicy(key.dev, key.inode, key.family, key.ip, key.port, decision); err != nil {
				log.Printf("warning: setting observed executable network policy for %s: %v", watchlist.FormatNetworkResource(host, entryPort), err)
				continue
			}
			d.debugf("installed observed executable network policy exe=%s host=%s ip=%s port=%d decision=%s", lookupExecutable, host, key.ip, key.port, rule.Decision)
			added = append(added, key)
		}
		if len(added) == 0 {
			return
		}
		d.networkWatchMu.Lock()
		if d.executableNetCache == nil {
			d.executableNetCache = make(map[executableNetworkPolicyCacheKey]uint8)
		}
		for _, key := range added {
			d.executableNetCache[key] = decision
		}
		d.networkWatchMu.Unlock()
	}

	for _, entry := range wl.Network {
		for _, rule := range entry.Rules {
			if !rule.IsEnabled() || rule.IsExpired() {
				continue
			}
			if rule.Executable == "*" {
				applyPolicies(entry.Destination, rule.Executable, true)
				continue
			}
			if _, ok := exactExecutablePath(rule.Executable); ok {
				applyPolicies(entry.Destination, rule.Executable, false)
			}
		}
	}

	for _, entry := range wl.Executables {
		for _, rule := range entry.Rules {
			if !rule.IsEnabled() || rule.IsExpired() || rule.Type != "network" {
				continue
			}
			if entry.Path == "*" {
				applyPolicies(rule.Resource, entry.Path, true)
				continue
			}
			if _, ok := exactExecutablePath(entry.Path); ok {
				applyPolicies(rule.Resource, entry.Path, false)
			}
		}
	}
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
