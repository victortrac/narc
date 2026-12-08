package daemon

import (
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
	SetFilePolicy(tgid uint32, dev uint32, inode uint64, decision uint8) error
	DeleteFilePolicy(tgid uint32, dev uint32, inode uint64) error
	SetExecutableFilePolicy(exeDev uint32, exeInode uint64, fileDev uint32, fileInode uint64, decision uint8) error
	DeleteExecutableFilePolicy(exeDev uint32, exeInode uint64, fileDev uint32, fileInode uint64) error
	SetNetworkPolicy(tgid uint32, family uint16, ip string, port uint16, decision uint8) error
	DeleteNetworkPolicy(tgid uint32, family uint16, ip string, port uint16) error
	SetExecutableNetworkPolicy(dev uint32, inode uint64, family uint16, ip string, port uint16, decision uint8) error
	DeleteExecutableNetworkPolicy(dev uint32, inode uint64, family uint16, ip string, port uint16) error
	SetNetworkWatch(family uint16, ip string, port uint16) error
	DeleteNetworkWatch(family uint16, ip string, port uint16) error
	SetExecutableHostnamePolicy(dev uint32, inode uint64, host string, port uint16, decision uint8) error
	DeleteExecutableHostnamePolicy(dev uint32, inode uint64, host string, port uint16) error
	SetExecutableHostnamePortPolicies(dev uint32, inode uint64, host string, entries []bpf.HostPortDecision) error
	DeleteExecutableHostnamePortPolicies(dev uint32, inode uint64, host string) error
	AddTaintedProcess(tgid uint32) error
	RemoveTaintedProcess(tgid uint32) error
	DeleteNetworkPoliciesForPID(tgid uint32) error
	SetEnforcementPaused(paused bool) error
	EventReader() (*ringbuf.Reader, error)
	CreateEventReader() (*ringbuf.Reader, error)
	DNSLookupEventReader() (*ringbuf.Reader, error)
	NetworkEventReader() (*ringbuf.Reader, error)
	ExecEventReader() (*ringbuf.Reader, error)
	ForkEventReader() (*ringbuf.Reader, error)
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
	watcherMu                      sync.Mutex
	watcher                        *watchlist.Manager
	loaderMu                       sync.RWMutex
	loader                         eventLoader
	server                         *api.Server
	notifierMu                     sync.Mutex
	notifier                       promptNotifier
	lifecycleMu                    sync.Mutex
	cancel                         context.CancelFunc
	bgParentCtx                    context.Context
	bgWG                           sync.WaitGroup
	applyWatchlistMu               sync.Mutex
	bgWalkMu                       sync.Mutex
	bgWalkCancel                   context.CancelFunc
	bgWalkDone                     chan struct{}
	sensitiveDirSyncCh             chan struct{}
	taintStore                     *taint.Store
	taintGraph                     *taint.Graph
	taintSaveMu                    sync.Mutex
	lastTaintSaveAt                time.Time
	taintSaveDirty                 bool
	taintSaveTimer                 *time.Timer
	providerCache                  *taint.ProviderCache
	dnsResolver                    taint.NetIPResolver
	trustedDNSResolver             taint.NetIPResolver
	seedResolvers                  []taint.NetIPResolver
	ptrLookup                      func(ctx context.Context, ip string) ([]string, error)
	hostnameLookupsMu              sync.Mutex
	hostnameLookups                *hostnameLookupCache
	failedHostLookups              map[string]time.Time
	providerRefresh                func(context.Context) error
	providerRefreshInterval        time.Duration
	resolvedNetworkRefreshInterval time.Duration
	watchlistRefreshInterval       time.Duration
	parentPIDLookup                func(uint32) (uint32, error)
	strictExecutableLookup         func(uint32) string
	processHasSurvivingThreads     func(uint32) bool
	// (dev,inode) -> path, protected by inodeMu
	inodeMu                  sync.RWMutex
	inodeCache               map[inodeCacheKey]string
	fastInodes               map[inodeCacheKey]string
	fastWatchlistInodes      map[inodeCacheKey]string
	backgroundInodes         map[inodeCacheKey]string
	fileWatchlistPrimed      bool
	lastFastPatterns         map[string]struct{}
	lastBgPatterns           []string
	executableFileMu         sync.Mutex
	executableFileCache      map[executableFilePolicyCacheKey]uint8
	pidPoliciesMu            sync.Mutex
	pidFilePolicies          map[uint32]map[inodeCacheKey]struct{}
	pidNetworkPolicies       map[uint32]map[pidNetworkPolicyKey]struct{}
	ipEnrichMu               sync.Mutex
	ipEnrichInFlight         map[string]struct{}
	ipEnrichSem              chan struct{}
	ipEnrichWG               sync.WaitGroup
	dnsRefreshMu             sync.Mutex
	dnsRefreshInFlight       map[string]struct{}
	dnsRefreshLastAt         map[string]time.Time
	dnsRefreshSem            chan struct{}
	networkWatchMu           sync.RWMutex
	networkWatchCache        map[networkWatchCacheKey]struct{}
	networkWatchHosts        map[string]map[uint16]struct{}
	policyHosts              map[string]struct{}
	hostnamePolicyCache      map[hostnamePolicyTemplateCacheKey]uint8
	hostnamePortPolicyCache  map[hostnamePolicyPortsCacheKey][]bpf.HostPortDecision
	executableNetCache       map[executableNetworkPolicyCacheKey]uint8
	promptedNetworkMu        sync.RWMutex
	promptedNetworkProcesses map[uint32]promptedNetworkProcessState
	networkWatchlistSig      string
	networkResyncPending     bool
	resolvedNetworkPrimed    bool
	enforcementMu            sync.RWMutex
	enforcementPaused        bool
	statusMu                 sync.RWMutex
	lastEnforcementChange    string
}

type executableFilePolicyCacheKey struct {
	exeDev    uint32
	exeInode  uint64
	fileDev   uint32
	fileInode uint64
}

type pidNetworkPolicyKey struct {
	family uint16
	ip     string
	port   uint16
}

type networkWatchCacheKey struct {
	family uint16
	ip     string
	port   uint16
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
		"oauth2.googleapis.com",
	},
	"azure": {
		"management.azure.com",
		"login.microsoftonline.com",
	},
	"github": {
		"github.com",
		"api.github.com",
	},
	"gitlab": {
		"gitlab.com",
	},
	"npm": {
		"registry.npmjs.org",
	},
	"pypi": {
		"pypi.org",
		"upload.pypi.org",
	},
	"cargo": {
		"crates.io",
	},
	"ai": {
		"api.openai.com",
		"api.anthropic.com",
		"generativelanguage.googleapis.com",
		"huggingface.co",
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
	proc := events.NewProcessor(eventCh, time.Second, cfg.MaxEvents)
	providerResolver := taint.NewTrustedResolver(cfg.TrustedDNSServers)

	watcher := watchlist.NewManager(userctx.RealHomeDir())
	watcher.SetSkipDirs(cfg.SkipGlobDirs)

	taintGraph := taint.NewGraphWithState(taint.DefaultClassifier{}, taintState)
	taintGraph.SetMaxHistoricalProcesses(cfg.MaxHistoricalProcesses)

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
		watcher:                        watcher,
		taintGraph:                     taintGraph,
		providerCache:                  taint.NewProviderCache(providerResolver, defaultProviderDomains),
		// Watchlist enforcement must resolve through the local system resolver so
		// preseeded IP rules match what local processes like curl will actually use.
		dnsResolver:                    net.DefaultResolver,
		trustedDNSResolver:             providerResolver,
		// Proactive hostname expansion can safely union the system resolver with
		// trusted upstream resolvers to arm more concrete IP rules before first use.
		seedResolvers:                  []taint.NetIPResolver{net.DefaultResolver, providerResolver},
		hostnameLookups:                newHostnameLookupCache(5 * time.Minute),
		providerRefresh:                nil,
		providerRefreshInterval:        15 * time.Minute,
		resolvedNetworkRefreshInterval: time.Duration(cfg.DNSRefreshSeconds) * time.Second,
		watchlistRefreshInterval:       time.Duration(cfg.WatchlistRefreshSeconds) * time.Second,
		parentPIDLookup:                readParentPID,
		inodeCache:                     inodeCache,
		fastInodes:                     make(map[inodeCacheKey]string),
		backgroundInodes:               make(map[inodeCacheKey]string),
		executableFileCache:            make(map[executableFilePolicyCacheKey]uint8),
		pidFilePolicies:                make(map[uint32]map[inodeCacheKey]struct{}),
		pidNetworkPolicies:             make(map[uint32]map[pidNetworkPolicyKey]struct{}),
		ipEnrichInFlight:               make(map[string]struct{}),
		ipEnrichSem:                    make(chan struct{}, 4),
		dnsRefreshInFlight:             make(map[string]struct{}),
		dnsRefreshLastAt:               make(map[string]time.Time),
		dnsRefreshSem:                  make(chan struct{}, 4),
		sensitiveDirSyncCh:             make(chan struct{}, 1),
		networkWatchCache:              make(map[networkWatchCacheKey]struct{}),
		networkWatchHosts:              make(map[string]map[uint16]struct{}),
		policyHosts:                    make(map[string]struct{}),
		hostnamePortPolicyCache:        make(map[hostnamePolicyPortsCacheKey][]bpf.HostPortDecision),
		executableNetCache:             make(map[executableNetworkPolicyCacheKey]uint8),
		promptedNetworkProcesses:       make(map[uint32]promptedNetworkProcessState),
		enforcementPaused:              cfg.EnforcementPaused,
	}
	if d.providerCache != nil {
		d.providerRefresh = d.providerCache.Refresh
	}

	d.server = api.NewServer(store, silenceStore, proc, token, cfg.Port, configDir, d.applyRule, d.applyWatchlist, d.taintSnapshot, nil, d.EnforcementPaused, d.SetEnforcementPaused)
	d.server.SetTaintActions(d.UntaintProcess, d.RemoveDerivedFile, d.ClearTaint)
	d.notifier = newDesktopNotifier(d.server.AcknowledgeDeniedEvent, d.server.SilenceDeniedEvent, d.server.AllowDeniedEvent, openBrowserURL, func() string {
		return fmt.Sprintf("http://127.0.0.1:%d#token=%s&route=policies", d.config.Port, d.token)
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

	selfPID := uint32(os.Getpid())
	graph := taint.NewGraphWithState(taint.DefaultClassifier{}, state)
	pruned := false
	for pid := range state.LiveProcesses {
		if pid != selfPID && processExists(pid) {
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

func (d *Daemon) getLoader() eventLoader {
	if d == nil {
		return nil
	}
	d.loaderMu.RLock()
	loader := d.loader
	d.loaderMu.RUnlock()
	return loader
}

func (d *Daemon) startBackground(fn func()) {
	d.bgWG.Add(1)
	go func() {
		defer d.bgWG.Done()
		fn()
	}()
}

func (d *Daemon) resolveStrictExecutable(pid uint32) string {
	if d != nil && d.strictExecutableLookup != nil {
		return strings.TrimSpace(d.strictExecutableLookup(pid))
	}
	return procutil.ResolveExecutableStrict(pid)
}

func (d *Daemon) backgroundParentContext() context.Context {
	if d == nil {
		return context.Background()
	}
	d.lifecycleMu.Lock()
	ctx := d.bgParentCtx
	d.lifecycleMu.Unlock()
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// Run starts the daemon, optionally loading BPF, and starts the API server.
// It blocks until the server exits.
func Run(ctx context.Context, d *Daemon, noBPF bool) error {
	runCtx, cancel := context.WithCancel(ctx)
	d.lifecycleMu.Lock()
	d.cancel = cancel
	d.bgParentCtx = runCtx
	d.lifecycleMu.Unlock()

	d.debugf("narc config dir: %s", d.configDir)

	if !noBPF {
		bpfLoadStart := time.Now()
		loader, err := bpf.Load()
		if err != nil {
			return fmt.Errorf("loading BPF: %w", err)
		}
		d.debugf("bpf.Load completed in %s", time.Since(bpfLoadStart))
		d.loaderMu.Lock()
		d.loader = loader
		d.loaderMu.Unlock()

		if err := loader.SetEnforcementPaused(d.EnforcementPaused()); err != nil {
			log.Printf("warning: initializing BPF enforcement pause state: %v", err)
		}
		d.syncAllTaintedProcesses()
	}
	if err := d.loadWatchlist(); err != nil {
		log.Printf("warning: loading watchlist: %v", err)
	}
	if !noBPF {
		d.startBackground(func() { d.readFileEvents(runCtx) })
		d.startBackground(func() { d.readCreateEvents(runCtx) })
		d.startBackground(func() { d.readDNSLookupEvents(runCtx) })
		d.startBackground(func() { d.readNetworkEvents(runCtx) })
		d.startBackground(func() { d.readExecEvents(runCtx) })
		d.startBackground(func() { d.readForkEvents(runCtx) })
		d.startBackground(func() { d.readExitEvents(runCtx) })
		d.startBackground(func() { d.forwardPrompts(runCtx) })
		d.startBackground(func() { d.refreshProviderCache(runCtx) })
		d.startBackground(func() { d.refreshResolvedNetworkLoop(runCtx) })
	}
	d.startBackground(func() { d.watchWatchlistLoop(runCtx) })
	d.startBackground(func() { d.watchSensitiveDirsLoop(runCtx) })
	d.startBackground(func() { d.refreshWatchlistLoop(runCtx) })

	d.infof("narc daemon starting on http://127.0.0.1:%d (run `narc ui` or `narc status` to open the dashboard)", d.config.Port)
	return d.server.Start(runCtx)
}

// Shutdown cancels the context and closes the BPF loader if loaded.
func (d *Daemon) Shutdown() {
	d.lifecycleMu.Lock()
	cancel := d.cancel
	d.cancel = nil
	d.lifecycleMu.Unlock()
	if cancel != nil {
		cancel()
	}
	d.bgWG.Wait()
	d.stopBackgroundGlobWalk()
	d.ipEnrichWG.Wait()
	d.flushTaintState()

	d.loaderMu.Lock()
	loader := d.loader
	d.loader = nil
	d.loaderMu.Unlock()
	if loader != nil {
		loader.Close()
	}

	d.notifierMu.Lock()
	notifier := d.notifier
	d.notifier = nil
	d.notifierMu.Unlock()
	if notifier != nil {
		notifier.Close()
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

	if d.configDir != "" {
		if err := config.Save(d.configDir, cfg); err != nil {
			d.enforcementMu.Lock()
			d.enforcementPaused = previous
			d.config.EnforcementPaused = previous
			d.enforcementMu.Unlock()
			return err
		}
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
	paused := d.EnforcementPaused()
	if loader := d.getLoader(); loader != nil {
		if err := loader.SetEnforcementPaused(paused); err != nil {
			return fmt.Errorf("updating BPF enforcement pause state: %w", err)
		}
	}
	if d.store != nil {
		if err := d.applyWatchlist(d.store.Get()); err != nil {
			return err
		}
	}
	if paused {
		if loader := d.getLoader(); loader != nil {
			if d.taintGraph != nil {
				for pid := range d.taintGraph.State().LiveProcesses {
					if err := loader.RemoveTaintedProcess(pid); err != nil && !isMissingBPFMapKeyError(err) {
						return fmt.Errorf("clearing tainted pid %d while paused: %w", pid, err)
					}
					if err := d.deleteTrackedNetworkPoliciesForPID(pid); err != nil {
						return fmt.Errorf("clearing network policies for pid %d while paused: %w", pid, err)
					}
				}
			}

			d.pidPoliciesMu.Lock()
			filePolicies := d.pidFilePolicies
			d.pidFilePolicies = make(map[uint32]map[inodeCacheKey]struct{})
			netPolicies := d.pidNetworkPolicies
			d.pidNetworkPolicies = make(map[uint32]map[pidNetworkPolicyKey]struct{})
			d.pidPoliciesMu.Unlock()

			for pid, keys := range filePolicies {
				for k := range keys {
					if err := loader.DeleteFilePolicy(pid, k.dev, k.inode); err != nil && !isMissingBPFMapKeyError(err) {
						return fmt.Errorf("clearing file policy for pid %d while paused: %w", pid, err)
					}
				}
			}
			for pid, keys := range netPolicies {
				for k := range keys {
					if err := loader.DeleteNetworkPolicy(pid, k.family, k.ip, k.port); err != nil && !isMissingBPFMapKeyError(err) {
						return fmt.Errorf("clearing network policies for pid %d while paused: %w", pid, err)
					}
				}
			}
		}
		return nil
	}
	if d.taintGraph != nil {
		for pid, proc := range d.taintGraph.State().LiveProcesses {
			d.syncExecutableNetworkPolicies(pid, proc.Executable, when)
			d.syncTaintedProcessNetworkPolicy(pid)
		}
	}
	if err := d.resyncPromptedNetworkProcesses(when); err != nil {
		return err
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
	err := d.applyWatchlistWithOptions(wl, applyWatchlistOptions{forceFullFileWalk: true})
	d.debugf("applyWatchlist completed in %s", time.Since(applyWatchlistStart))
	return err
}

func (d *Daemon) pruneMissingDerivedFiles() {
	if d == nil || d.taintGraph == nil {
		return
	}
	pruned := d.taintGraph.PruneMissingDerivedFiles()
	if len(pruned) == 0 {
		return
	}
	for _, path := range pruned {
		if err := d.removeUnwatchedDerivedInode(path); err != nil {
			log.Printf("warning: removing pruned derived inode for %s: %v", path, err)
		}
	}
	d.saveTaintState()
	d.broadcastTaintUpdate()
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
			d.pruneMissingDerivedFiles()
			if err := d.loadWatchlist(); err != nil {
				log.Printf("warning: refreshing watchlist: %v", err)
			}
		}
	}
}

func signalEventFD(fd int) {
	var one [8]byte
	nativeEndian.PutUint64(one[:], 1)
	_, _ = unix.Write(fd, one[:])
}

func drainEventFD(fd int) {
	var buf [8]byte
	for {
		_, err := unix.Read(fd, buf[:])
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return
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

	wakeFD, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		log.Printf("warning: creating watchlist watcher eventfd: %v", err)
		return
	}
	stopWake := make(chan struct{})
	wakeDone := make(chan struct{})
	go func() {
		defer close(wakeDone)
		select {
		case <-ctx.Done():
			signalEventFD(wakeFD)
		case <-stopWake:
		}
	}()
	defer func() {
		close(stopWake)
		<-wakeDone
		_ = unix.Close(wakeFD)
	}()

	pollFDs := []unix.PollFd{
		{Fd: int32(fd), Events: unix.POLLIN},
		{Fd: int32(wakeFD), Events: unix.POLLIN},
	}

	buf := make([]byte, 4096)
	for {
		if ctx.Err() != nil {
			return
		}

		pollFDs[0].Revents = 0
		pollFDs[1].Revents = 0
		_, err := unix.Poll(pollFDs, -1)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			log.Printf("warning: polling watchlist file events: %v", err)
			return
		}
		if pollFDs[1].Revents&unix.POLLIN != 0 {
			drainEventFD(wakeFD)
			if ctx.Err() != nil {
				return
			}
		}
		if pollFDs[0].Revents&unix.POLLIN == 0 {
			continue
		}

		for {
			n, err := unix.Read(fd, buf)
			if err != nil {
				if errors.Is(err, unix.EINTR) {
					continue
				}
				if errors.Is(err, unix.EAGAIN) {
					break
				}
				log.Printf("warning: reading watchlist file events: %v", err)
				return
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

				changed, err := d.store.HasChangedOnDisk()
				if err != nil {
					log.Printf("warning: checking watchlist file change: %v", err)
					continue
				}
				if !changed {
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
}

func (d *Daemon) triggerSensitiveDirSync() {
	if d == nil || d.sensitiveDirSyncCh == nil {
		return
	}
	select {
	case d.sensitiveDirSyncCh <- struct{}{}:
	default:
	}
}

func (d *Daemon) watchSensitiveDirsLoop(ctx context.Context) {
	if d == nil || d.store == nil {
		return
	}

	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		log.Printf("warning: starting sensitive dir watcher: %v", err)
		return
	}
	defer unix.Close(fd)

	wakeFD, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		log.Printf("warning: creating sensitive dir watcher eventfd: %v", err)
		return
	}
	stopWake := make(chan struct{})
	wakeDone := make(chan struct{})
	go func() {
		defer close(wakeDone)
		for {
			select {
			case <-ctx.Done():
				signalEventFD(wakeFD)
				return
			case <-stopWake:
				return
			case <-d.sensitiveDirSyncCh:
				signalEventFD(wakeFD)
			}
		}
	}()
	defer func() {
		close(stopWake)
		<-wakeDone
		_ = unix.Close(wakeFD)
	}()

	watchesByDir := make(map[string]int)
	dirsByWD := make(map[int]string)

	syncWatches := func() {
		if d.store == nil {
			return
		}
		desired := collectSensitiveParentDirs(d.store.Get(), userctx.RealHomeDir())
		for dir, wd := range watchesByDir {
			if _, ok := desired[dir]; ok {
				continue
			}
			_, _ = unix.InotifyRmWatch(fd, uint32(wd))
			delete(watchesByDir, dir)
			delete(dirsByWD, wd)
		}
		for dir := range desired {
			if _, ok := watchesByDir[dir]; ok {
				continue
			}
			wd, err := unix.InotifyAddWatch(fd, dir, unix.IN_MOVED_TO|unix.IN_CREATE|unix.IN_CLOSE_WRITE)
			if err != nil {
				d.debugf("watching sensitive directory %s failed: %v", dir, err)
				continue
			}
			watchesByDir[dir] = wd
			dirsByWD[wd] = dir
		}
	}

	syncWatches()

	pollFDs := []unix.PollFd{
		{Fd: int32(fd), Events: unix.POLLIN},
		{Fd: int32(wakeFD), Events: unix.POLLIN},
	}

	buf := make([]byte, 4096)
	for {
		if ctx.Err() != nil {
			return
		}

		pollFDs[0].Revents = 0
		pollFDs[1].Revents = 0
		_, err := unix.Poll(pollFDs, -1)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			log.Printf("warning: polling sensitive dir events: %v", err)
			return
		}
		if pollFDs[1].Revents&unix.POLLIN != 0 {
			drainEventFD(wakeFD)
			if ctx.Err() != nil {
				return
			}
			syncWatches()
		}
		if pollFDs[0].Revents&unix.POLLIN == 0 {
			continue
		}

		for {
			n, err := unix.Read(fd, buf)
			if err != nil {
				if errors.Is(err, unix.EINTR) {
					continue
				}
				if errors.Is(err, unix.EAGAIN) {
					break
				}
				log.Printf("warning: reading sensitive dir events: %v", err)
				return
			}
			if n < unix.SizeofInotifyEvent {
				continue
			}

			wl := d.store.Get()
			patterns := collectFileWatchResources(wl)
			for offset := 0; offset+unix.SizeofInotifyEvent <= n; {
				event := (*unix.InotifyEvent)(unsafe.Pointer(&buf[offset]))
				offset += unix.SizeofInotifyEvent

				nameLen := int(event.Len)
				if offset+nameLen > n {
					break
				}

				name := strings.TrimRight(string(buf[offset:offset+nameLen]), "\x00")
				offset += nameLen
				if name == "" {
					continue
				}

				dir, ok := dirsByWD[int(event.Wd)]
				if !ok {
					continue
				}
				fullPath := filepath.Join(dir, name)
				matched := false
				for _, p := range patterns {
					if strings.Contains(p, "**") {
						continue
					}
					if watchlist.MatchesPath(p, fullPath) {
						matched = true
						break
					}
				}
				if matched {
					d.refreshWatchedSingleFile(fullPath, wl)
				}
			}
		}
	}
}

func collectSensitiveParentDirs(wl watchlist.Watchlist, homeDir string) map[string]struct{} {
	dirs := make(map[string]struct{})
	for _, raw := range collectFileWatchResources(wl) {
		p := strings.TrimSpace(raw)
		if p == "" || strings.Contains(p, "**") {
			continue
		}
		if p == "~" {
			p = homeDir
		} else if strings.HasPrefix(p, "~/") && homeDir != "" {
			p = filepath.Join(homeDir, p[2:])
		}
		dir := filepath.Dir(p)
		if dir == "" || dir == "." || strings.ContainsAny(dir, "*?[") || !filepath.IsAbs(dir) {
			continue
		}
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			continue
		}
		dirs[filepath.Clean(dir)] = struct{}{}
	}
	return dirs
}

func (d *Daemon) refreshWatchedSingleFile(fullPath string, wl watchlist.Watchlist) {
	entry, ok := d.ensureWatcher().ResolveSinglePath(fullPath)
	if !ok {
		return
	}
	newKey := newInodeCacheKey(entry.Dev, entry.Inode)

	var replaced []inodeCacheKey
	d.inodeMu.Lock()
	if d.inodeCache == nil {
		d.inodeCache = make(map[inodeCacheKey]string)
	}
	if d.fastInodes == nil {
		d.fastInodes = make(map[inodeCacheKey]string)
	}
	for k, existingPath := range d.inodeCache {
		if existingPath == entry.Path && k != newKey {
			replaced = append(replaced, k)
		}
	}
	for _, oldKey := range replaced {
		delete(d.inodeCache, oldKey)
		delete(d.fastInodes, oldKey)
		delete(d.backgroundInodes, oldKey)
	}
	_, already := d.inodeCache[newKey]
	d.inodeCache[newKey] = entry.Path
	d.fastInodes[newKey] = entry.Path
	d.inodeMu.Unlock()

	if loader := d.getLoader(); loader != nil {
		for _, oldKey := range replaced {
			if err := loader.RemoveSensitiveInode(oldKey.dev, oldKey.inode); err != nil && !isMissingBPFMapKeyError(err) {
				log.Printf("warning: removing replaced sensitive inode for %s: %v", entry.Path, err)
			}
			d.removeExecutableFilePoliciesForFileInode(oldKey)
		}
		if !already {
			if err := loader.AddSensitiveInode(newKey.dev, newKey.inode); err != nil {
				log.Printf("warning: adding watched sensitive inode for %s: %v", entry.Path, err)
			}
		}
	}
	d.syncExecutableFilePoliciesForInode(wl, newKey, entry.Path)
}

func (d *Daemon) refreshResolvedNetworkLoop(ctx context.Context) {
	if !d.isResolvedNetworkPrimed() {
		if err := d.refreshResolvedNetworkState(time.Now()); err != nil {
			log.Printf("warning: refreshing resolved network state: %v", err)
		}
	}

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
		case <-tickerCh:
		}

		if err := d.refreshResolvedNetworkState(time.Now()); err != nil {
			log.Printf("warning: refreshing resolved network state: %v", err)
		}
	}
}

func (d *Daemon) ensureWatcher() *watchlist.Manager {
	d.watcherMu.Lock()
	defer d.watcherMu.Unlock()
	if d.watcher == nil {
		w := watchlist.NewManager(userctx.RealHomeDir())
		w.SetSkipDirs(d.config.SkipGlobDirs)
		d.watcher = w
	}
	return d.watcher
}

func (d *Daemon) stopBackgroundGlobWalk() {
	d.bgWalkMu.Lock()
	cancel := d.bgWalkCancel
	done := d.bgWalkDone
	d.bgWalkCancel = nil
	d.bgWalkDone = nil
	d.bgWalkMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

func (d *Daemon) startBackgroundGlobWalk(wl watchlist.Watchlist, bgPatterns []string) {
	if len(bgPatterns) == 0 {
		return
	}
	parentCtx := d.backgroundParentContext()
	bgCtx, bgCancel := context.WithCancel(parentCtx)
	done := make(chan struct{})

	d.bgWalkMu.Lock()
	d.bgWalkCancel = bgCancel
	d.bgWalkDone = done
	d.bgWalkMu.Unlock()

	watcher := d.ensureWatcher()
	go func() {
		defer close(done)
		defer bgCancel()

		discovered := make(map[inodeCacheKey]string)
		err := watcher.ResolveGlobsStream(bgCtx, bgPatterns, 64, func(batch []watchlist.InodeEntry) error {
			var toAdd []watchlist.InodeEntry

			d.inodeMu.Lock()
			if d.inodeCache == nil {
				d.inodeCache = make(map[inodeCacheKey]string)
			}
			if d.backgroundInodes == nil {
				d.backgroundInodes = make(map[inodeCacheKey]string)
			}
			for _, e := range batch {
				k := newInodeCacheKey(e.Dev, e.Inode)
				discovered[k] = e.Path
				d.backgroundInodes[k] = e.Path
				if _, exists := d.inodeCache[k]; !exists {
					toAdd = append(toAdd, e)
				}
				d.inodeCache[k] = e.Path
			}
			d.inodeMu.Unlock()

			loader := d.getLoader()
			currentWL := wl
			if d.store != nil {
				currentWL = d.store.Get()
			}
			for _, e := range toAdd {
				k := newInodeCacheKey(e.Dev, e.Inode)
				if loader != nil {
					if err := loader.AddSensitiveInode(k.dev, k.inode); err != nil {
						log.Printf("warning: adding background sensitive inode for %s: %v", e.Path, err)
					}
				}
				d.syncExecutableFilePoliciesForInode(currentWL, k, e.Path)
			}
			return nil
		})
		if err != nil {
			return
		}

		var stale []inodeCacheKey
		d.inodeMu.Lock()
		for k := range d.backgroundInodes {
			if _, ok := discovered[k]; ok {
				continue
			}
			delete(d.backgroundInodes, k)
			if _, inFast := d.fastInodes[k]; !inFast {
				delete(d.inodeCache, k)
				stale = append(stale, k)
			}
		}
		d.inodeMu.Unlock()

		loader := d.getLoader()
		for _, k := range stale {
			if loader != nil {
				if err := loader.RemoveSensitiveInode(k.dev, k.inode); err != nil && !isMissingBPFMapKeyError(err) {
					log.Printf("warning: removing stale background sensitive inode (%d,%d): %v", k.dev, k.inode, err)
				}
			}
			d.removeExecutableFilePoliciesForFileInode(k)
		}
	}()
}

type applyWatchlistOptions struct {
	forceFullFileWalk bool
}

func normalizedUniquePatterns(patterns []string) []string {
	if len(patterns) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(patterns))
	out := make([]string, 0, len(patterns))
	for _, p := range patterns {
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func equalStringSlices(a, b []string) bool {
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

// applyWatchlist resolves the watchlist, updates the BPF sensitive inode map,
// and replaces the daemon's inode cache with the new snapshot.
func (d *Daemon) applyWatchlist(wl watchlist.Watchlist) error {
	return d.applyWatchlistWithOptions(wl, applyWatchlistOptions{})
}

func (d *Daemon) applyWatchlistWithOptions(wl watchlist.Watchlist, opts applyWatchlistOptions) error {
	d.applyWatchlistMu.Lock()
	defer d.applyWatchlistMu.Unlock()

	watcher := d.ensureWatcher()
	fastPatterns, bgPatterns := watcher.SplitPatterns(collectFileWatchResources(wl))
	normalizedBgPatterns := normalizedUniquePatterns(bgPatterns)
	bgPatternsChanged := opts.forceFullFileWalk || !d.fileWatchlistPrimed || !equalStringSlices(d.lastBgPatterns, normalizedBgPatterns)
	if bgPatternsChanged {
		d.stopBackgroundGlobWalk()
	}

	nextFastPatternSet := make(map[string]struct{}, len(fastPatterns))
	for _, p := range fastPatterns {
		nextFastPatternSet[p] = struct{}{}
	}

	canReuseFastInodes := !opts.forceFullFileWalk && d.fileWatchlistPrimed
	if canReuseFastInodes {
		for prev := range d.lastFastPatterns {
			if _, ok := nextFastPatternSet[prev]; !ok {
				canReuseFastInodes = false
				break
			}
		}
	}

	var newFastWatchlist map[inodeCacheKey]string
	if canReuseFastInodes {
		newFastWatchlist = make(map[inodeCacheKey]string, len(d.fastWatchlistInodes))
		for k, p := range d.fastWatchlistInodes {
			newFastWatchlist[k] = p
		}
		var addedPatterns []string
		for p := range nextFastPatternSet {
			if _, ok := d.lastFastPatterns[p]; !ok {
				addedPatterns = append(addedPatterns, p)
			}
		}
		if len(addedPatterns) > 0 {
			resolveAddedStart := time.Now()
			addedEntries, err := watcher.ResolveGlobs(addedPatterns)
			if err != nil {
				return fmt.Errorf("resolving added globs: %w", err)
			}
			for _, e := range addedEntries {
				newFastWatchlist[newInodeCacheKey(e.Dev, e.Inode)] = e.Path
			}
			d.debugf("watcher.ResolveGlobs for %d added fast watchlist patterns completed in %s", len(addedPatterns), time.Since(resolveAddedStart))
		}
	} else {
		var entries []watchlist.InodeEntry
		if len(fastPatterns) > 0 {
			resolvePersistedStart := time.Now()
			var err error
			entries, err = watcher.ResolveGlobs(fastPatterns)
			if err != nil {
				return fmt.Errorf("resolving globs: %w", err)
			}
			d.debugf("watcher.ResolveGlobs for fast watchlist patterns completed in %s", time.Since(resolvePersistedStart))
		}
		newFastWatchlist = make(map[inodeCacheKey]string, len(entries))
		for _, e := range entries {
			newFastWatchlist[newInodeCacheKey(e.Dev, e.Inode)] = e.Path
		}
	}

	newFast := make(map[inodeCacheKey]string, len(newFastWatchlist))
	for k, p := range newFastWatchlist {
		newFast[k] = p
	}

	if d.taintGraph != nil {
		resolveDerivedStart := time.Now()
		derivedCount := 0
		for path := range d.taintGraph.State().DerivedFiles {
			if entry, ok := watcher.ResolveSinglePath(path); ok {
				newFast[newInodeCacheKey(entry.Dev, entry.Inode)] = entry.Path
				derivedCount++
			}
		}
		if derivedCount > 0 {
			d.debugf("watcher.ResolveSinglePath for %d derived watchlist paths completed in %s", derivedCount, time.Since(resolveDerivedStart))
		}
	}

	oldCache := d.snapshotInodeCache()
	var oldBackground map[inodeCacheKey]string
	if len(bgPatterns) > 0 {
		oldBackground = d.snapshotBackgroundInodes()
	}

	newCache := make(map[inodeCacheKey]string, len(newFast)+len(oldBackground))
	for k, p := range oldBackground {
		newCache[k] = p
	}
	for k, p := range newFast {
		newCache[k] = p
	}

	loader := d.getLoader()
	if loader != nil {
		for key, path := range oldCache {
			if _, ok := newCache[key]; ok {
				continue
			}
			if err := loader.RemoveSensitiveInode(key.dev, key.inode); err != nil && !isMissingBPFMapKeyError(err) {
				return fmt.Errorf("removing sensitive inode for %s: %w", path, err)
			}
		}
		for key, path := range newCache {
			if _, ok := oldCache[key]; ok {
				continue
			}
			if err := loader.AddSensitiveInode(key.dev, key.inode); err != nil {
				return fmt.Errorf("adding sensitive inode for %s: %w", path, err)
			}
		}
	}

	d.inodeMu.Lock()
	d.inodeCache = newCache
	d.fastInodes = newFast
	if len(bgPatterns) == 0 {
		d.backgroundInodes = make(map[inodeCacheKey]string)
	}
	d.inodeMu.Unlock()
	d.fastWatchlistInodes = newFastWatchlist
	d.lastFastPatterns = nextFastPatternSet
	d.lastBgPatterns = normalizedBgPatterns
	d.fileWatchlistPrimed = true

	if err := d.syncExecutableFilePolicies(wl, newCache); err != nil {
		return err
	}

	// Only resource-centric network entries should seed the global watch caches.
	// Executable-centric network rules are enforced via executable policy maps and
	// should not cause unrelated processes to emit audit-only ALLOWED events.
	networkWatchResources := append([]string(nil), wl.NetworkDestinations()...)
	newNetworkWatchHosts := buildNetworkWatchHosts(networkWatchResources)
	newPolicyHosts := buildPolicyHosts(wl)
	newHostnamePortPolicyCache := d.resolveHostnamePortPolicies(wl)
	newHostnamePolicyCache := d.resolveHostnamePolicyTemplates(newHostnamePortPolicyCache)
	oldHostnamePortPolicyCache := d.snapshotHostnamePortPolicyCache()
	oldHostnamePolicyCache := d.snapshotHostnamePolicyCache()
	if loader != nil {
		for key, entries := range oldHostnamePortPolicyCache {
			if newEntries, ok := newHostnamePortPolicyCache[key]; ok && equalHostPortDecisions(entries, newEntries) {
				continue
			}
			if err := loader.DeleteExecutableHostnamePortPolicies(key.dev, key.inode, key.host); err != nil && !isMissingBPFMapKeyError(err) {
				return fmt.Errorf("removing hostname port policy for %s: %w", key.host, err)
			}
		}
		for key, entries := range newHostnamePortPolicyCache {
			if oldEntries, ok := oldHostnamePortPolicyCache[key]; ok && equalHostPortDecisions(oldEntries, entries) {
				continue
			}
			if err := loader.SetExecutableHostnamePortPolicies(key.dev, key.inode, key.host, entries); err != nil {
				return fmt.Errorf("adding hostname port policy for %s: %w", key.host, err)
			}
		}
		for key, decision := range oldHostnamePolicyCache {
			if newDecision, ok := newHostnamePolicyCache[key]; ok && newDecision == decision {
				continue
			}
			if err := loader.DeleteExecutableHostnamePolicy(key.dev, key.inode, key.host, key.port); err != nil && !isMissingBPFMapKeyError(err) {
				return fmt.Errorf("removing hostname policy %s: %w", watchlist.FormatNetworkResource(key.host, key.port), err)
			}
		}
		for key, decision := range newHostnamePolicyCache {
			if oldDecision, ok := oldHostnamePolicyCache[key]; ok && oldDecision == decision {
				continue
			}
			if err := loader.SetExecutableHostnamePolicy(key.dev, key.inode, key.host, key.port, decision); err != nil {
				return fmt.Errorf("adding hostname policy %s: %w", watchlist.FormatNetworkResource(key.host, key.port), err)
			}
		}
	}

	networkWatchlistSig, err := networkWatchlistSignature(wl)
	if err != nil {
		return fmt.Errorf("serializing network watchlist state: %w", err)
	}

	d.networkWatchMu.Lock()
	d.networkWatchHosts = newNetworkWatchHosts
	d.policyHosts = newPolicyHosts
	d.hostnamePortPolicyCache = newHostnamePortPolicyCache
	d.hostnamePolicyCache = newHostnamePolicyCache
	d.networkWatchMu.Unlock()
	d.markPromptedNetworkResyncIfWatchlistChanged(networkWatchlistSig)

	if err := d.refreshResolvedNetworkStateLocked(time.Now(), false); err != nil {
		return fmt.Errorf("refreshing resolved network state: %w", err)
	}

	d.triggerSensitiveDirSync()
	if bgPatternsChanged && len(bgPatterns) > 0 {
		d.startBackgroundGlobWalk(wl, bgPatterns)
	}

	d.debugf("loaded %d fast sensitive paths (%d background patterns) from %s", len(newFast), len(bgPatterns), config.WatchlistPath(d.configDir))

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
				// Allow + NoTaint rules on executables act as taint exemptions for
				// already-watched files and must not expand the watched inode set.
				if strings.EqualFold(r.Decision, "allow") && r.NoTaint {
					continue
				}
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

const (
	maxConcurrentDNSLookups = 10
	failedDNSLookupCacheTTL = 60 * time.Second
	maxFailedHostLookups    = 2048
)

func (d *Daemon) isRecentlyFailedHostLookup(host string, when time.Time) bool {
	d.hostnameLookupsMu.Lock()
	defer d.hostnameLookupsMu.Unlock()
	if d.failedHostLookups == nil {
		return false
	}
	failedAt, ok := d.failedHostLookups[host]
	if !ok {
		return false
	}
	if when.Sub(failedAt) >= failedDNSLookupCacheTTL || when.Before(failedAt) {
		delete(d.failedHostLookups, host)
		return false
	}
	return true
}

func (d *Daemon) recordHostLookupOutcome(host string, addrs []netip.Addr, when time.Time) {
	d.hostnameLookupsMu.Lock()
	defer d.hostnameLookupsMu.Unlock()
	if len(addrs) > 0 {
		delete(d.failedHostLookups, host)
		return
	}
	if d.failedHostLookups == nil {
		d.failedHostLookups = make(map[string]time.Time)
	}
	if len(d.failedHostLookups) >= maxFailedHostLookups {
		for k, failedAt := range d.failedHostLookups {
			if when.Sub(failedAt) >= failedDNSLookupCacheTTL || when.Before(failedAt) {
				delete(d.failedHostLookups, k)
			}
		}
		if len(d.failedHostLookups) >= maxFailedHostLookups {
			clear(d.failedHostLookups)
		}
	}
	d.failedHostLookups[host] = when
}

func (d *Daemon) resolveNetworkTargetsByResource(resources []string, when time.Time, forceFresh bool) map[string][]resolvedNetworkTarget {
	resources = normalizeUniqueNetworkResources(resources)
	targetsByResource := make(map[string][]resolvedNetworkTarget, len(resources))
	hostAddrs := make(map[string][]netip.Addr)
	hostResources := make(map[string][]struct {
		resource string
		port     uint16
	})

	cache := d.ensureHostnameLookupCache()
	var hostsToResolve []string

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

		if _, seen := hostResources[host]; !seen {
			if !forceFresh {
				if cached := cache.LookupHost(host, when); len(cached) > 0 {
					hostAddrs[host] = cached
				} else if d.isRecentlyFailedHostLookup(host, when) {
					hostAddrs[host] = nil
				} else {
					hostsToResolve = append(hostsToResolve, host)
				}
			} else {
				hostsToResolve = append(hostsToResolve, host)
			}
		}
		hostResources[host] = append(hostResources[host], struct {
			resource string
			port     uint16
		}{resource: resource, port: port})
	}

	if len(hostsToResolve) == 1 {
		host := hostsToResolve[0]
		addrs := d.seedResolveHostname(host, when)
		d.recordHostLookupOutcome(host, addrs, when)
		hostAddrs[host] = addrs
	} else if len(hostsToResolve) > 1 {
		resolvedAddrs := make([][]netip.Addr, len(hostsToResolve))
		sem := make(chan struct{}, maxConcurrentDNSLookups)
		var wg sync.WaitGroup
		for i, host := range hostsToResolve {
			wg.Add(1)
			sem <- struct{}{}
			go func(idx int, h string) {
				defer wg.Done()
				defer func() { <-sem }()
				addrs := d.seedResolveHostname(h, when)
				d.recordHostLookupOutcome(h, addrs, when)
				resolvedAddrs[idx] = addrs
			}(i, host)
		}
		wg.Wait()
		for i, host := range hostsToResolve {
			hostAddrs[host] = resolvedAddrs[i]
		}
	}

	for host, entries := range hostResources {
		addrs := hostAddrs[host]
		for _, entry := range entries {
			targets := make([]resolvedNetworkTarget, 0, len(addrs))
			for _, addr := range addrs {
				family, ok := networkFamily(addr.String())
				if !ok {
					continue
				}
				targets = append(targets, resolvedNetworkTarget{
					ip:     addr.String(),
					port:   entry.port,
					family: family,
				})
			}
			targetsByResource[entry.resource] = targets
		}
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
			dev, inode, ok = d.cachedExecutableIdentity(lookupExecutable)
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
	d.applyWatchlistMu.Lock()
	defer d.applyWatchlistMu.Unlock()
	return d.refreshResolvedNetworkStateLocked(when, true)
}

func (d *Daemon) refreshResolvedNetworkStateLocked(when time.Time, forceFresh bool) error {
	if d.store == nil {
		return nil
	}

	wl := d.store.Get()
	policyTargetsByResource := d.resolveNetworkTargetsByResource(collectNetworkWatchResources(wl), when, forceFresh)
	newNetworkWatchCache := resolveNetworkWatchEntriesFromTargets(filterResolvedNetworkTargets(policyTargetsByResource, wl.NetworkDestinations()))
	newExecutableNetCache := d.resolveExecutableNetworkPoliciesFromTargets(wl, policyTargetsByResource)
	oldNetworkWatchCache := d.snapshotNetworkWatchCache()
	oldExecutableNetCache := d.snapshotExecutableNetworkPolicyCache()

	if loader := d.getLoader(); loader != nil {
		for key := range oldNetworkWatchCache {
			if _, ok := newNetworkWatchCache[key]; ok {
				continue
			}
			if err := loader.DeleteNetworkWatch(key.family, key.ip, key.port); err != nil && !isMissingBPFMapKeyError(err) {
				return fmt.Errorf("removing network watch %s: %w", watchlist.FormatNetworkResource(key.ip, key.port), err)
			}
		}
		for key := range newNetworkWatchCache {
			if _, ok := oldNetworkWatchCache[key]; ok {
				continue
			}
			if err := loader.SetNetworkWatch(key.family, key.ip, key.port); err != nil {
				return fmt.Errorf("adding network watch %s: %w", watchlist.FormatNetworkResource(key.ip, key.port), err)
			}
		}
		for key, decision := range oldExecutableNetCache {
			if newDecision, ok := newExecutableNetCache[key]; ok && newDecision == decision {
				continue
			}
			if err := loader.DeleteExecutableNetworkPolicy(key.dev, key.inode, key.family, key.ip, key.port); err != nil && !isMissingBPFMapKeyError(err) {
				return fmt.Errorf("removing executable network policy %s: %w", watchlist.FormatNetworkResource(key.ip, key.port), err)
			}
		}
		for key, decision := range newExecutableNetCache {
			if oldDecision, ok := oldExecutableNetCache[key]; ok && oldDecision == decision {
				continue
			}
			if err := loader.SetExecutableNetworkPolicy(key.dev, key.inode, key.family, key.ip, key.port, decision); err != nil {
				return fmt.Errorf("adding executable network policy %s: %w", watchlist.FormatNetworkResource(key.ip, key.port), err)
			}
		}
	}

	d.networkWatchMu.Lock()
	d.networkWatchCache = newNetworkWatchCache
	d.executableNetCache = newExecutableNetCache
	d.resolvedNetworkPrimed = true
	d.networkWatchMu.Unlock()

	if d.shouldResyncPromptedNetworkProcesses(when) {
		if err := d.resyncPromptedNetworkProcesses(when); err != nil {
			return err
		}
		d.clearPromptedNetworkResyncPending()
	}
	return nil
}

func (d *Daemon) setFilePolicyForPID(tgid uint32, dev uint32, inode uint64, decision uint8) error {
	loader := d.getLoader()
	if loader == nil {
		return nil
	}
	if err := loader.SetFilePolicy(tgid, dev, inode, decision); err != nil {
		return err
	}
	if tgid != 0 {
		d.pidPoliciesMu.Lock()
		if d.pidFilePolicies == nil {
			d.pidFilePolicies = make(map[uint32]map[inodeCacheKey]struct{})
		}
		keys := d.pidFilePolicies[tgid]
		if keys == nil {
			keys = make(map[inodeCacheKey]struct{})
			d.pidFilePolicies[tgid] = keys
		}
		keys[newInodeCacheKey(dev, inode)] = struct{}{}
		d.pidPoliciesMu.Unlock()
	}
	return nil
}

func (d *Daemon) setNetworkPolicyForPID(tgid uint32, family uint16, ip string, port uint16, decision uint8) error {
	loader := d.getLoader()
	if loader == nil {
		return nil
	}
	if err := loader.SetNetworkPolicy(tgid, family, ip, port, decision); err != nil {
		return err
	}
	if tgid != 0 {
		d.pidPoliciesMu.Lock()
		if d.pidNetworkPolicies == nil {
			d.pidNetworkPolicies = make(map[uint32]map[pidNetworkPolicyKey]struct{})
		}
		keys := d.pidNetworkPolicies[tgid]
		if keys == nil {
			keys = make(map[pidNetworkPolicyKey]struct{})
			d.pidNetworkPolicies[tgid] = keys
		}
		keys[pidNetworkPolicyKey{family: family, ip: ip, port: port}] = struct{}{}
		d.pidPoliciesMu.Unlock()
	}
	return nil
}

func (d *Daemon) deleteTrackedNetworkPoliciesForPID(tgid uint32) error {
	d.pidPoliciesMu.Lock()
	keys := d.pidNetworkPolicies[tgid]
	delete(d.pidNetworkPolicies, tgid)
	d.pidPoliciesMu.Unlock()

	loader := d.getLoader()
	if loader == nil || len(keys) == 0 {
		return nil
	}
	for k := range keys {
		if err := loader.DeleteNetworkPolicy(tgid, k.family, k.ip, k.port); err != nil && !isMissingBPFMapKeyError(err) {
			return err
		}
	}
	return nil
}

func (d *Daemon) collectExecutableFileTargets(wl watchlist.Watchlist) (map[string][]string, []string) {
	directExes := make(map[string][]string)
	var wildcardPatterns []string

	for _, entry := range wl.Files {
		if entry.Path == "" {
			continue
		}
		for _, r := range watchlist.OrderedRules(entry.Rules) {
			if r.Executable == "*" {
				wildcardPatterns = append(wildcardPatterns, entry.Path)
				continue
			}
			if exePath, ok := exactExecutablePath(r.Executable); ok {
				directExes[exePath] = append(directExes[exePath], entry.Path)
			}
		}
	}

	for _, entry := range wl.Executables {
		for _, r := range watchlist.OrderedRules(entry.Rules) {
			if r.Type != "file" || r.Resource == "" {
				continue
			}
			if entry.Path == "*" {
				wildcardPatterns = append(wildcardPatterns, r.Resource)
				continue
			}
			if exePath, ok := exactExecutablePath(entry.Path); ok {
				directExes[exePath] = append(directExes[exePath], r.Resource)
			}
		}
	}

	return directExes, wildcardPatterns
}

func matchesAnyPathPattern(patterns []string, path string) bool {
	for _, p := range patterns {
		if watchlist.MatchesPath(p, path) {
			return true
		}
	}
	return false
}

func (d *Daemon) fileRuleDecisionValue(executable, filePath string, rule watchlist.Rule) (uint8, bool) {
	switch rule.Decision {
	case "allow":
		if rule.NoTaint || d.isTaintExemptRead(executable, filePath) {
			return bpf.DecisionAllowNoTaint, true
		}
		return bpf.DecisionAllow, true
	case "deny":
		return bpf.DecisionDeny, true
	default:
		return 0, false
	}
}

func (d *Daemon) resolveExecutableFilePolicies(wl watchlist.Watchlist, inodeEntries map[inodeCacheKey]string) map[executableFilePolicyCacheKey]uint8 {
	if d.store == nil || d.EnforcementPaused() || len(inodeEntries) == 0 {
		return nil
	}

	directExes, wildcardPatterns := d.collectExecutableFileTargets(wl)
	if len(directExes) == 0 && len(wildcardPatterns) == 0 {
		return nil
	}

	policies := make(map[executableFilePolicyCacheKey]uint8)
	for exePath, patterns := range directExes {
		exeDev, exeInode, ok := d.cachedExecutableIdentity(exePath)
		if !ok {
			continue
		}
		for fileKey, filePath := range inodeEntries {
			if !matchesAnyPathPattern(patterns, filePath) {
				continue
			}
			rule, found := d.store.LookupRule(exePath, "file", filePath)
			var decision uint8
			if found {
				var ok bool
				decision, ok = d.fileRuleDecisionValue(exePath, filePath, rule)
				if !ok {
					continue
				}
			} else if d.isTaintExemptRead(exePath, filePath) {
				decision = bpf.DecisionAllowNoTaint
			} else {
				continue
			}
			policies[executableFilePolicyCacheKey{
				exeDev:    exeDev,
				exeInode:  exeInode,
				fileDev:   fileKey.dev,
				fileInode: fileKey.inode,
			}] = decision
		}
	}

	if len(wildcardPatterns) > 0 {
		for fileKey, filePath := range inodeEntries {
			if !matchesAnyPathPattern(wildcardPatterns, filePath) {
				continue
			}
			rule, found := d.store.LookupRule("/__narc_wildcard__", "file", filePath)
			if !found {
				continue
			}
			decision, ok := d.fileRuleDecisionValue("/__narc_wildcard__", filePath, rule)
			if !ok {
				continue
			}
			policies[executableFilePolicyCacheKey{
				exeDev:    0,
				exeInode:  0,
				fileDev:   fileKey.dev,
				fileInode: fileKey.inode,
			}] = decision
		}
	}

	return policies
}

func (d *Daemon) syncExecutableFilePolicies(wl watchlist.Watchlist, inodeEntries map[inodeCacheKey]string) error {
	newCache := d.resolveExecutableFilePolicies(wl, inodeEntries)

	d.executableFileMu.Lock()
	oldCache := make(map[executableFilePolicyCacheKey]uint8, len(d.executableFileCache))
	for k, v := range d.executableFileCache {
		oldCache[k] = v
	}
	d.executableFileMu.Unlock()

	if loader := d.getLoader(); loader != nil {
		for key := range oldCache {
			if _, ok := newCache[key]; ok {
				continue
			}
			if err := loader.DeleteExecutableFilePolicy(key.exeDev, key.exeInode, key.fileDev, key.fileInode); err != nil && !isMissingBPFMapKeyError(err) {
				return fmt.Errorf("removing executable file policy: %w", err)
			}
		}
		for key, decision := range newCache {
			if oldDecision, ok := oldCache[key]; ok && oldDecision == decision {
				continue
			}
			if err := loader.SetExecutableFilePolicy(key.exeDev, key.exeInode, key.fileDev, key.fileInode, decision); err != nil {
				return fmt.Errorf("setting executable file policy: %w", err)
			}
		}
	}

	d.executableFileMu.Lock()
	if newCache == nil {
		d.executableFileCache = make(map[executableFilePolicyCacheKey]uint8)
	} else {
		d.executableFileCache = newCache
	}
	d.executableFileMu.Unlock()
	return nil
}

func (d *Daemon) syncExecutableFilePoliciesForInode(wl watchlist.Watchlist, fileKey inodeCacheKey, filePath string) {
	if d.store == nil || d.EnforcementPaused() {
		return
	}
	entries := d.resolveExecutableFilePolicies(wl, map[inodeCacheKey]string{fileKey: filePath})
	if len(entries) == 0 {
		return
	}

	if loader := d.getLoader(); loader != nil {
		for key, decision := range entries {
			if err := loader.SetExecutableFilePolicy(key.exeDev, key.exeInode, key.fileDev, key.fileInode, decision); err != nil {
				log.Printf("warning: setting executable file policy for %s: %v", filePath, err)
			}
		}
	}

	d.executableFileMu.Lock()
	if d.executableFileCache == nil {
		d.executableFileCache = make(map[executableFilePolicyCacheKey]uint8)
	}
	for key, decision := range entries {
		d.executableFileCache[key] = decision
	}
	d.executableFileMu.Unlock()
}

func (d *Daemon) removeExecutableFilePoliciesForFileInode(fileKey inodeCacheKey) {
	var toDelete []executableFilePolicyCacheKey
	d.executableFileMu.Lock()
	for key := range d.executableFileCache {
		if key.fileDev == fileKey.dev && key.fileInode == fileKey.inode {
			toDelete = append(toDelete, key)
			delete(d.executableFileCache, key)
		}
	}
	d.executableFileMu.Unlock()

	loader := d.getLoader()
	if loader == nil {
		return
	}
	for _, key := range toDelete {
		if err := loader.DeleteExecutableFilePolicy(key.exeDev, key.exeInode, key.fileDev, key.fileInode); err != nil && !isMissingBPFMapKeyError(err) {
			log.Printf("warning: deleting executable file policy: %v", err)
		}
	}
}

// applyRule is called by the API server when a prompt response has been
// given. It sets the corresponding BPF policy map entry.
func (d *Daemon) applyRule(r watchlist.Rule, e events.Event) {
	if d.getLoader() == nil || d.EnforcementPaused() {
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
			if err := d.setNetworkPolicyForPID(e.PID, target.family, target.ip, target.port, decision); err != nil {
				log.Printf("warning: setting BPF network policy for pid %d: %v", e.PID, err)
			}
		}
		return
	}

	if decision == bpf.DecisionAllow && (r.NoTaint || d.isTaintExemptRead(e.Executable, e.FilePath)) {
		decision = bpf.DecisionAllowNoTaint
	}
	if err := d.setFilePolicyForPID(e.PID, e.Dev, e.Inode, decision); err != nil {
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

const taintSaveThrottleInterval = 250 * time.Millisecond

func (d *Daemon) broadcastTaintUpdate() {
	if d == nil || d.server == nil {
		return
	}
	hub := d.server.Hub()
	if hub == nil {
		return
	}
	hub.BroadcastTyped("taint_update", d.taintSnapshot())
}

func (d *Daemon) saveTaintState() {
	if d == nil || d.taintStore == nil || d.taintGraph == nil {
		return
	}
	now := time.Now()
	d.taintSaveMu.Lock()
	if d.lastTaintSaveAt.IsZero() || now.Sub(d.lastTaintSaveAt) > taintSaveThrottleInterval {
		d.lastTaintSaveAt = now
		d.taintSaveDirty = false
		if d.taintSaveTimer != nil {
			d.taintSaveTimer.Stop()
			d.taintSaveTimer = nil
		}
		state := d.taintGraph.State()
		d.taintSaveMu.Unlock()
		if err := d.taintStore.Save(state); err != nil {
			log.Printf("warning: saving taint state: %v", err)
		}
		return
	}

	d.taintSaveDirty = true
	if d.taintSaveTimer == nil {
		wait := taintSaveThrottleInterval - now.Sub(d.lastTaintSaveAt)
		if wait <= 0 {
			wait = taintSaveThrottleInterval
		}
		d.taintSaveTimer = time.AfterFunc(wait, func() {
			d.flushTaintState()
		})
	}
	d.taintSaveMu.Unlock()
}

func (d *Daemon) flushTaintState() {
	if d == nil || d.taintStore == nil || d.taintGraph == nil {
		return
	}
	d.taintSaveMu.Lock()
	if d.taintSaveTimer != nil {
		d.taintSaveTimer.Stop()
		d.taintSaveTimer = nil
	}
	if !d.taintSaveDirty {
		d.taintSaveMu.Unlock()
		return
	}
	d.taintSaveDirty = false
	d.lastTaintSaveAt = time.Now()
	state := d.taintGraph.State()
	d.taintSaveMu.Unlock()
	if err := d.taintStore.Save(state); err != nil {
		log.Printf("warning: flushing taint state: %v", err)
	}
}

func (d *Daemon) saveTaintStateNow() error {
	if d == nil || d.taintStore == nil || d.taintGraph == nil {
		return nil
	}
	d.taintSaveMu.Lock()
	if d.taintSaveTimer != nil {
		d.taintSaveTimer.Stop()
		d.taintSaveTimer = nil
	}
	d.taintSaveDirty = false
	d.lastTaintSaveAt = time.Now()
	state := d.taintGraph.State()
	d.taintSaveMu.Unlock()
	return d.taintStore.Save(state)
}

func (d *Daemon) isTaintExemptRead(executable, filePath string) bool {
	executable = strings.TrimSpace(executable)
	if d == nil || executable == "" || filePath == "" {
		return false
	}
	if d.store != nil && d.store.ShouldSkipTaint(executable, filePath) {
		return true
	}
	return false
}

func (d *Daemon) isPathInPersistentWatchlist(path string) bool {
	if d == nil || d.store == nil || path == "" {
		return false
	}
	for _, pattern := range collectFileWatchResources(d.store.Get()) {
		if watchlist.MatchesPath(pattern, path) {
			return true
		}
	}
	return false
}

func (d *Daemon) removeUnwatchedDerivedInode(path string) error {
	if path == "" || d.isPathInPersistentWatchlist(path) {
		return nil
	}
	var toRemove []inodeCacheKey
	d.inodeMu.Lock()
	for k, p := range d.inodeCache {
		if p == path {
			delete(d.inodeCache, k)
			delete(d.fastInodes, k)
			delete(d.backgroundInodes, k)
			toRemove = append(toRemove, k)
		}
	}
	d.inodeMu.Unlock()

	loader := d.getLoader()
	for _, k := range toRemove {
		if loader != nil {
			if err := loader.RemoveSensitiveInode(k.dev, k.inode); err != nil && !isMissingBPFMapKeyError(err) {
				return err
			}
		}
		d.removeExecutableFilePoliciesForFileInode(k)
	}
	return nil
}

// UntaintProcess clears live taint for pid, removes BPF taint/network blocks, and broadcasts taint_update.
func (d *Daemon) UntaintProcess(pid uint32) (bool, error) {
	if d == nil || d.taintGraph == nil || pid == 0 {
		return false, nil
	}
	if !d.taintGraph.UntaintProcess(pid, time.Now()) {
		return false, nil
	}

	if loader := d.getLoader(); loader != nil {
		if err := loader.RemoveTaintedProcess(pid); err != nil && !isMissingBPFMapKeyError(err) {
			return true, err
		}
	}
	if err := d.deleteTrackedNetworkPoliciesForPID(pid); err != nil {
		return true, err
	}
	d.deletePromptedNetworkProcess(pid)

	if err := d.saveTaintStateNow(); err != nil {
		return true, err
	}
	d.broadcastTaintUpdate()
	return true, nil
}

// RemoveDerivedFile removes a derived watched file from taint state, cleans BPF sensitive_inodes if not persistently watched, and broadcasts taint_update.
func (d *Daemon) RemoveDerivedFile(path string) (bool, error) {
	path = strings.TrimSpace(path)
	if d == nil || d.taintGraph == nil || path == "" {
		return false, nil
	}
	if !d.taintGraph.RemoveDerivedFile(path) {
		return false, nil
	}

	if err := d.removeUnwatchedDerivedInode(path); err != nil {
		return true, err
	}
	if err := d.saveTaintStateNow(); err != nil {
		return true, err
	}
	d.broadcastTaintUpdate()
	return true, nil
}

// ClearTaint moves all live tainted processes to history, clears all derived files, cleans BPF state, and broadcasts taint_update.
func (d *Daemon) ClearTaint() error {
	if d == nil || d.taintGraph == nil {
		return nil
	}
	pids, files := d.taintGraph.ClearAllLive(time.Now())
	loader := d.getLoader()
	for _, pid := range pids {
		if loader != nil {
			if err := loader.RemoveTaintedProcess(pid); err != nil && !isMissingBPFMapKeyError(err) {
				return err
			}
		}
		if err := d.deleteTrackedNetworkPoliciesForPID(pid); err != nil {
			return err
		}
		d.deletePromptedNetworkProcess(pid)
	}
	for _, path := range files {
		if err := d.removeUnwatchedDerivedInode(path); err != nil {
			return err
		}
	}
	if err := d.saveTaintStateNow(); err != nil {
		return err
	}
	d.broadcastTaintUpdate()
	return nil
}

func (d *Daemon) recordFileReadTaint(e *events.Event, when time.Time) bool {
	if e == nil {
		return false
	}
	return d.recordFileReadTaintForExecutable(e, e.Executable, when)
}

func (d *Daemon) recordFileReadTaintForExecutable(e *events.Event, securityExe string, when time.Time) bool {
	if d.taintGraph == nil || e == nil || e.FilePath == "" {
		return false
	}
	if strings.EqualFold(e.Decision, "denied") || d.isTaintExemptRead(securityExe, e.FilePath) {
		if _, alreadyTainted := d.taintGraph.State().LiveProcesses[e.PID]; !alreadyTainted {
			if loader := d.getLoader(); loader != nil {
				_ = loader.RemoveTaintedProcess(e.PID)
			}
		}
		return false
	}

	proc, ok := d.taintGraph.RecordFileRead(e.PID, e.UID, e.Username, e.UserKind, e.Executable, e.FilePath, when)
	if !ok {
		return false
	}

	e.Tainted = true
	e.ProviderTags = append([]string(nil), proc.ProviderTags...)
	e.TaintReason = proc.TaintReason

	d.saveTaintState()
	d.syncTaintedProcessNetworkPolicy(e.PID)
	d.broadcastTaintUpdate()

	return true
}

func (d *Daemon) recordExecTaint(pid uint32, executable string, when time.Time) bool {
	if d.taintGraph == nil {
		return false
	}
	if len(d.taintGraph.State().LiveProcesses) == 0 {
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

	d.saveTaintState()
	d.syncTaintedProcessNetworkPolicy(pid)
	d.broadcastTaintUpdate()

	return true
}

func (d *Daemon) handleForkEvent(parentPID, childPID uint32, when time.Time) bool {
	if d.taintGraph == nil || parentPID == 0 || childPID == 0 {
		return false
	}
	exe := d.resolveStrictExecutable(childPID)
	if !d.taintGraph.RecordChildProcess(parentPID, childPID, exe, when) {
		return false
	}
	d.saveTaintState()
	d.broadcastTaintUpdate()
	d.syncTaintedProcessNetworkPolicy(childPID)
	return true
}

func (d *Daemon) recordProcessExit(pid uint32, when time.Time) bool {
	if d.taintGraph == nil {
		return false
	}
	if !d.taintGraph.RemoveProcess(pid, when) {
		return false
	}
	d.saveTaintState()
	return true
}

func processHasSurvivingThreads(tgid uint32) bool {
	if tgid == 0 {
		return false
	}
	entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", tgid))
	if err != nil {
		return false
	}
	for _, entry := range entries {
		tid, err := strconv.ParseUint(entry.Name(), 10, 32)
		if err != nil {
			continue
		}
		if isThreadAlive(tgid, uint32(tid)) {
			return true
		}
	}
	return false
}

func isThreadAlive(tgid, tid uint32) bool {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%d/status", tgid, tid))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "State:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return false
		}
		state := fields[1]
		return state != "Z" && state != "X" && state != "x"
	}
	return false
}

func (d *Daemon) hasSurvivingThreads(tgid uint32) bool {
	if d != nil && d.processHasSurvivingThreads != nil {
		return d.processHasSurvivingThreads(tgid)
	}
	return processHasSurvivingThreads(tgid)
}

func (d *Daemon) hasTrackedProcessState(tgid uint32) bool {
	if tgid == 0 {
		return false
	}
	d.pidPoliciesMu.Lock()
	_, hasFile := d.pidFilePolicies[tgid]
	_, hasNet := d.pidNetworkPolicies[tgid]
	d.pidPoliciesMu.Unlock()
	if hasFile || hasNet {
		return true
	}
	d.promptedNetworkMu.RLock()
	_, hasPrompted := d.promptedNetworkProcesses[tgid]
	d.promptedNetworkMu.RUnlock()
	if hasPrompted {
		return true
	}
	d.hostnameLookupsMu.Lock()
	cache := d.hostnameLookups
	d.hostnameLookupsMu.Unlock()
	if cache != nil && cache.HasPID(tgid) {
		return true
	}
	if d.taintGraph != nil {
		if _, ok := d.taintGraph.State().LiveProcesses[tgid]; ok {
			return true
		}
	}
	return false
}

func (d *Daemon) handleProcessExit(tgid, tid uint32, when time.Time) {
	if !d.hasTrackedProcessState(tgid) {
		return
	}

	// sched_process_exit fires per thread; the kernel emits exit_events only
	// when signal->live reaches 0 (which may have tid != tgid if the main
	// thread exited first via pthread_exit). Always verify via /proc/<tgid>/task
	// that no surviving threads remain before tearing down process-level state.
	if d.hasSurvivingThreads(tgid) {
		return
	}

	d.hostnameLookupsMu.Lock()
	cache := d.hostnameLookups
	d.hostnameLookupsMu.Unlock()
	if cache != nil {
		cache.RemovePID(tgid)
	}

	d.pidPoliciesMu.Lock()
	fileKeys := d.pidFilePolicies[tgid]
	delete(d.pidFilePolicies, tgid)
	netKeys := d.pidNetworkPolicies[tgid]
	delete(d.pidNetworkPolicies, tgid)
	d.pidPoliciesMu.Unlock()

	loader := d.getLoader()
	if loader != nil {
		for k := range fileKeys {
			if err := loader.DeleteFilePolicy(tgid, k.dev, k.inode); err != nil && !isMissingBPFMapKeyError(err) {
				log.Printf("warning: deleting file policy for pid %d: %v", tgid, err)
			}
		}
		for k := range netKeys {
			if err := loader.DeleteNetworkPolicy(tgid, k.family, k.ip, k.port); err != nil && !isMissingBPFMapKeyError(err) {
				log.Printf("warning: deleting network policy for pid %d: %v", tgid, err)
			}
		}
	}
	d.deletePromptedNetworkProcess(tgid)
	if !d.recordProcessExit(tgid, when) {
		return
	}
	d.broadcastTaintUpdate()
}

func resolveCreatedFilePath(pid uint32, dfd int32, filePath string) string {
	if filePath == "" || filepath.IsAbs(filePath) {
		return filePath
	}
	if dfd >= 0 {
		baseDir, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", pid, dfd))
		if err != nil || baseDir == "" {
			return ""
		}
		return filepath.Clean(filepath.Join(baseDir, filePath))
	}
	if cwd, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid)); err == nil && cwd != "" {
		return filepath.Clean(filepath.Join(cwd, filePath))
	}
	return filePath
}

func (d *Daemon) recordCreatedFile(e *events.Event, when time.Time) bool {
	return d.recordCreatedFileWithDFD(e, -100, when)
}

func (d *Daemon) recordCreatedFileWithDFD(e *events.Event, dfd int32, when time.Time) bool {
	if d.taintGraph == nil || e == nil || e.FilePath == "" {
		return false
	}

	e.FilePath = resolveCreatedFilePath(e.PID, dfd, e.FilePath)
	if e.FilePath == "" {
		return false
	}

	file, ok := d.taintGraph.RecordCreatedFile(e.PID, e.FilePath, when)
	if !ok {
		return false
	}

	e.Tainted = true
	e.ProviderTags = append([]string(nil), file.ProviderTags...)
	e.TaintReason = file.TaintReason

	d.saveTaintState()
	d.broadcastTaintUpdate()

	if entry, ok := d.ensureWatcher().ResolveSinglePath(e.FilePath); ok {
		key := newInodeCacheKey(entry.Dev, entry.Inode)
		d.inodeMu.Lock()
		if d.inodeCache == nil {
			d.inodeCache = make(map[inodeCacheKey]string)
		}
		if d.fastInodes == nil {
			d.fastInodes = make(map[inodeCacheKey]string)
		}
		_, already := d.inodeCache[key]
		d.inodeCache[key] = entry.Path
		d.fastInodes[key] = entry.Path
		d.inodeMu.Unlock()

		if loader := d.getLoader(); loader != nil && !already {
			if err := loader.AddSensitiveInode(entry.Dev, entry.Inode); err != nil {
				log.Printf("warning: adding derived sensitive inode for %s: %v", entry.Path, err)
			}
		}
		if d.store != nil {
			d.syncExecutableFilePoliciesForInode(d.store.Get(), key, entry.Path)
		}
	}

	return true
}

type orderedNetworkRule struct {
	resource string
	rule     watchlist.Rule
}

func collectOrderedNetworkRules(wl watchlist.Watchlist, executable string) []orderedNetworkRule {
	var items []orderedNetworkRule
	for _, entry := range wl.Network {
		for _, r := range watchlist.OrderedRules(entry.Rules) {
			if !watchlist.MatchesExecutable(r.Executable, executable) {
				continue
			}
			items = append(items, orderedNetworkRule{
				resource: entry.Destination,
				rule:     r,
			})
		}
	}
	for _, entry := range wl.Executables {
		if !watchlist.MatchesExecutable(entry.Path, executable) {
			continue
		}
		for _, r := range watchlist.OrderedRules(entry.Rules) {
			if r.Type != "network" || r.Resource == "" {
				continue
			}
			items = append(items, orderedNetworkRule{
				resource: r.Resource,
				rule:     r,
			})
		}
	}
	sort.SliceStable(items, func(i, j int) bool {
		oi, oj := items[i].rule.Order, items[j].rule.Order
		if oi == 0 && oj == 0 {
			return false
		}
		if oi == 0 {
			return true
		}
		if oj == 0 {
			return false
		}
		return oi < oj
	})
	return items
}

func (d *Daemon) syncTaintedProcessNetworkPolicy(pid uint32) {
	loader := d.getLoader()
	if loader == nil || d.taintGraph == nil || d.EnforcementPaused() {
		return
	}

	state := d.taintGraph.State()
	proc, ok := state.LiveProcesses[pid]
	if !ok {
		return
	}

	if err := loader.AddTaintedProcess(pid); err != nil {
		log.Printf("warning: marking tainted pid %d: %v", pid, err)
	}

	if d.providerCache != nil {
		for _, tag := range proc.ProviderTags {
			for _, addr := range d.providerCache.ProviderAddrs(tag) {
				ipStr := addr.Unmap().String()
				if !taint.IsPublicIP(ipStr) {
					continue
				}
				family, ok := networkFamily(ipStr)
				if !ok {
					continue
				}
				if err := d.setNetworkPolicyForPID(pid, family, ipStr, 443, bpf.DecisionAllow); err != nil {
					log.Printf("warning: preloading provider network policy for pid %d: %v", pid, err)
				}
			}
		}
	}

	if d.store != nil {
		wl := d.store.Get()
		when := time.Now()
		for _, item := range collectOrderedNetworkRules(wl, proc.Executable) {
			rule := item.rule
			if winning, found := d.store.LookupRule(proc.Executable, "network", item.resource); found {
				rule = winning
			}
			decision, ok := ruleDecisionValue(rule.Decision)
			if !ok {
				continue
			}
			for _, target := range d.resolveNetworkPolicyTargets(item.resource, when) {
				if err := d.setNetworkPolicyForPID(pid, target.family, target.ip, target.port, decision); err != nil {
					log.Printf("warning: preloading stored network policy for pid %d: %v", pid, err)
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
	if d.getLoader() == nil || d.store == nil || d.EnforcementPaused() {
		return
	}

	wl := d.store.Get()
	resolveTargets := d.resolveNetworkPolicyTargets
	if fresh {
		resolveTargets = d.resolveNetworkPolicyTargetsFresh
	}
	for _, item := range collectOrderedNetworkRules(wl, executable) {
		rule := item.rule
		if winning, found := d.store.LookupRule(executable, "network", item.resource); found {
			rule = winning
		}
		decision, ok := ruleDecisionValue(rule.Decision)
		if !ok {
			continue
		}
		for _, target := range resolveTargets(item.resource, when) {
			if err := d.setNetworkPolicyForPID(pid, target.family, target.ip, target.port, decision); err != nil {
				log.Printf("warning: preloading stored network policy for pid %d: %v", pid, err)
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
	return d.prepareNetworkEventForExecutable(e, e.Executable, when)
}

func (d *Daemon) prepareNetworkEventForExecutable(e *events.Event, securityExe string, when time.Time) bool {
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
	resolved := d.resolveNetworkAccessDecisionForExecutable(e, securityExe)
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
	if e == nil {
		return "allowed"
	}
	return d.resolveNetworkAccessDecisionForExecutable(e, e.Executable)
}

func (d *Daemon) resolveNetworkAccessDecisionForExecutable(e *events.Event, securityExe string) string {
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
		rule, ok := d.store.LookupRule(securityExe, "network", resourceValue)
		if ok {
			d.debugf("resolveNetworkAccessDecision matched rule exe=%s resource=%s decision=%s", securityExe, resourceValue, rule.Decision)
			return ruleDecisionName(rule.Decision)
		}
	}

	for _, resourceValue := range networkDecisionResources(*e) {
		if d.store.HasNetworkEntry(resourceValue) {
			d.debugf("resolveNetworkAccessDecision matched watched entry exe=%s resource=%s without rule", securityExe, resourceValue)
			return "pending"
		}
	}

	d.debugf("resolveNetworkAccessDecision default-allowed exe=%s resources=%v", securityExe, networkDecisionResources(*e))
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
	return d.resolveFileAccessDecisionForExecutable(e, e.Executable)
}

func (d *Daemon) resolveFileAccessDecisionForExecutable(e events.Event, securityExe string) events.Event {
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

	rule, ok := d.store.LookupRule(securityExe, "file", e.FilePath)
	if !ok {
		e.Decision = "allowed"
		return e
	}

	decision, ok := d.fileRuleDecisionValue(securityExe, e.FilePath, rule)
	if !ok {
		e.Decision = "allowed"
		return e
	}

	if d.getLoader() != nil {
		if err := d.setFilePolicyForPID(e.PID, e.Dev, e.Inode, decision); err != nil {
			log.Printf("warning: setting policy from store: %v", err)
		}
	}

	e.Decision = ruleDecisionName(rule.Decision)
	return e
}

func (d *Daemon) processFileEvent(e events.Event, when time.Time) events.Event {
	return d.processFileEventForExecutable(e, e.Executable, when)
}

func (d *Daemon) processFileEventForExecutable(e events.Event, securityExe string, when time.Time) events.Event {
	e = d.resolveFileAccessDecisionForExecutable(e, securityExe)
	if !strings.EqualFold(e.Decision, "denied") {
		d.recordFileReadTaintForExecutable(&e, securityExe, when)
	}
	d.annotateDeniedEventReview(&e, when)
	return e
}

func closeRingbufOnCancel(ctx context.Context, reader *ringbuf.Reader) func() {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			reader.Close()
		case <-done:
		}
	}()
	return func() { close(done) }
}

// readFileEvents reads file access audit events from the BPF ring buffer.
func (d *Daemon) readFileEvents(ctx context.Context) {
	loader := d.getLoader()
	if loader == nil {
		return
	}
	reader, err := loader.EventReader()
	if err != nil {
		log.Printf("error: creating file event reader: %v", err)
		return
	}
	defer reader.Close()
	stopCloser := closeRingbufOnCancel(ctx, reader)
	defer stopCloser()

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
		strictExe := d.resolveStrictExecutable(e.PID)
		if strictExe != "" {
			e.Executable = strictExe
		} else {
			e.Executable = procutil.ResolveExecutable(e.PID, e.Comm)
		}
		e.FilePath = d.resolveAuditFilePath(e.Dev, e.Inode, e.FilePath)
		e.Type = events.FileAccess
		e = d.processFileEventForExecutable(e, strictExe, time.Now())

		recorded, ok := d.processor.RecordEvent(e)
		if ok {
			d.logLiveEvent(recorded)
			d.server.Hub().BroadcastTyped("event", recorded)
		}
	}
}

// readNetworkEvents reads outbound network audit events from the BPF ring buffer.
func (d *Daemon) readNetworkEvents(ctx context.Context) {
	loader := d.getLoader()
	if loader == nil {
		return
	}
	reader, err := loader.NetworkEventReader()
	if err != nil {
		log.Printf("error: creating network event reader: %v", err)
		return
	}
	defer reader.Close()
	stopCloser := closeRingbufOnCancel(ctx, reader)
	defer stopCloser()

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
		strictExe := d.resolveStrictExecutable(e.PID)
		if strictExe != "" {
			e.Executable = strictExe
		} else {
			e.Executable = procutil.ResolveExecutable(e.PID, e.Comm)
		}
		if !d.prepareNetworkEventForExecutable(&e, strictExe, when) {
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
	loader := d.getLoader()
	if loader == nil {
		return
	}
	reader, err := loader.DNSLookupEventReader()
	if err != nil {
		log.Printf("error: creating dns lookup event reader: %v", err)
		return
	}
	defer reader.Close()
	stopCloser := closeRingbufOnCancel(ctx, reader)
	defer stopCloser()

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
		var reported []netip.Addr
		if lookup.Address.IsValid() {
			reported = []netip.Addr{lookup.Address}
		}
		d.enqueueObservedHostnameLookup(ctx, lookup.PID, lookup.Host, reported, when)
	}
}

// readCreateEvents reads tainted file-creation events from the BPF ring buffer.
func (d *Daemon) readCreateEvents(ctx context.Context) {
	loader := d.getLoader()
	if loader == nil {
		return
	}
	reader, err := loader.CreateEventReader()
	if err != nil {
		log.Printf("error: creating create event reader: %v", err)
		return
	}
	defer reader.Close()
	stopCloser := closeRingbufOnCancel(ctx, reader)
	defer stopCloser()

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

		e, dfd := parseCreateEventWithDFD(record.RawSample)
		populateEventActor(&e)
		e.Executable = procutil.ResolveExecutable(e.PID, e.Comm)
		if !d.recordCreatedFileWithDFD(&e, dfd, time.Now()) {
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
	loader := d.getLoader()
	if loader == nil {
		return
	}
	reader, err := loader.ExecEventReader()
	if err != nil {
		log.Printf("error: creating exec event reader: %v", err)
		return
	}
	defer reader.Close()
	stopCloser := closeRingbufOnCancel(ctx, reader)
	defer stopCloser()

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

		pid := nativeEndian.Uint32(record.RawSample[0:4])

		strictExe := d.resolveStrictExecutable(pid)
		when := time.Now()
		d.recordExecTaint(pid, strictExe, when)

		wl := d.store.Get()
		d.prepopulateGlobFilePoliciesForExecutable(pid, strictExe, wl)

		d.syncExecutableNetworkPoliciesResolved(pid, strictExe, when)
		d.syncTaintedProcessNetworkPolicy(pid)
	}
}

func isGlobExecutablePattern(pattern string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" || pattern == "*" {
		return false
	}
	_, exact := exactExecutablePath(pattern)
	return !exact
}

// prepopulateGlobFilePoliciesForExecutable populates per-PID file_policy
// entries only for glob-pattern executable rules. Exact executables and
// wildcard "*" rules are already enforced in-kernel via executable_file_policy.
func (d *Daemon) prepopulateGlobFilePoliciesForExecutable(tgid uint32, executable string, wl watchlist.Watchlist) {
	if d.getLoader() == nil || d.EnforcementPaused() || executable == "" {
		return
	}

	var matchedPatterns []string
	for _, entry := range wl.Files {
		if entry.Path == "" {
			continue
		}
		for _, r := range entry.Rules {
			if !r.IsEnabled() || r.IsExpired() || !isGlobExecutablePattern(r.Executable) {
				continue
			}
			if watchlist.MatchesExecutable(r.Executable, executable) {
				matchedPatterns = append(matchedPatterns, entry.Path)
				break
			}
		}
	}
	for _, entry := range wl.Executables {
		if !isGlobExecutablePattern(entry.Path) || !watchlist.MatchesExecutable(entry.Path, executable) {
			continue
		}
		for _, r := range entry.Rules {
			if !r.IsEnabled() || r.IsExpired() || r.Type != "file" || r.Resource == "" {
				continue
			}
			matchedPatterns = append(matchedPatterns, r.Resource)
		}
	}
	if len(matchedPatterns) == 0 {
		return
	}

	inodes := d.snapshotInodeCache()
	for k, p := range inodes {
		if !matchesAnyPathPattern(matchedPatterns, p) {
			continue
		}
		var decision uint8
		if d.store != nil {
			rule, found := d.store.LookupRule(executable, "file", p)
			if !found {
				if !d.isTaintExemptRead(executable, p) {
					continue
				}
				decision = bpf.DecisionAllowNoTaint
			} else {
				var ok bool
				decision, ok = d.fileRuleDecisionValue(executable, p, rule)
				if !ok {
					continue
				}
			}
		} else {
			continue
		}
		if err := d.setFilePolicyForPID(tgid, k.dev, k.inode, decision); err != nil {
			log.Printf("warning: pre-populating policy for pid %d: %v", tgid, err)
		}
	}
}

func (d *Daemon) prepopulateFilePoliciesForExecutable(tgid uint32, executable string, wl watchlist.Watchlist) {
	if d.getLoader() == nil || d.EnforcementPaused() {
		return
	}

	inodes := d.snapshotInodeCache()
	for k, p := range inodes {
		var candidates []watchlist.Rule
		for _, entry := range wl.Files {
			if !watchlist.MatchesPath(entry.Path, p) {
				continue
			}
			for _, r := range entry.Rules {
				if !r.IsEnabled() || r.IsExpired() {
					continue
				}
				if watchlist.MatchesExecutable(r.Executable, executable) {
					candidates = append(candidates, r)
				}
			}
		}
		for _, entry := range wl.Executables {
			if !watchlist.MatchesExecutable(entry.Path, executable) {
				continue
			}
			for _, r := range entry.Rules {
				if !r.IsEnabled() || r.IsExpired() || r.Type != "file" || r.Resource == "" {
					continue
				}
				if watchlist.MatchesPath(r.Resource, p) {
					candidates = append(candidates, r)
				}
			}
		}
		ordered := watchlist.OrderedRules(candidates)
		var decision uint8
		if len(ordered) == 0 {
			if !d.isTaintExemptRead(executable, p) {
				continue
			}
			decision = bpf.DecisionAllowNoTaint
		} else {
			winner := ordered[len(ordered)-1]
			var ok bool
			decision, ok = d.fileRuleDecisionValue(executable, p, winner)
			if !ok {
				continue
			}
		}
		if err := d.setFilePolicyForPID(tgid, k.dev, k.inode, decision); err != nil {
			log.Printf("warning: pre-populating policy for pid %d: %v", tgid, err)
		}
	}
}

// readForkEvents reads tainted process fork events from the BPF ring buffer.
func (d *Daemon) readForkEvents(ctx context.Context) {
	loader := d.getLoader()
	if loader == nil {
		return
	}
	reader, err := loader.ForkEventReader()
	if err != nil {
		log.Printf("error: creating fork event reader: %v", err)
		return
	}
	defer reader.Close()
	stopCloser := closeRingbufOnCancel(ctx, reader)
	defer stopCloser()

	for {
		record, err := reader.Read()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if err == ringbuf.ErrClosed {
				return
			}
			log.Printf("error: reading fork event: %v", err)
			continue
		}

		if len(record.RawSample) < 8 {
			continue
		}

		parentTGID, childTGID := parseForkEvent(record.RawSample)
		d.handleForkEvent(parentTGID, childTGID, time.Now())
	}
}

// readExitEvents reads process exit events from the BPF ring buffer.
func (d *Daemon) readExitEvents(ctx context.Context) {
	loader := d.getLoader()
	if loader == nil {
		return
	}
	reader, err := loader.ExitEventReader()
	if err != nil {
		log.Printf("error: creating exit event reader: %v", err)
		return
	}
	defer reader.Close()
	stopCloser := closeRingbufOnCancel(ctx, reader)
	defer stopCloser()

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

		tgid := nativeEndian.Uint32(record.RawSample[0:4])
		tid := nativeEndian.Uint32(record.RawSample[4:8])

		d.handleProcessExit(tgid, tid, time.Now())
	}
}

// forwardPrompts reads prompts from the processor and broadcasts them via WebSocket,
// also triggering desktop notifications.
func (d *Daemon) forwardPrompts(ctx context.Context) {
	ch := d.processor.Prompts()
	notifySem := make(chan struct{}, 4)
	for {
		select {
		case <-ctx.Done():
			return
		case prompt := <-ch:
			d.server.Hub().BroadcastTyped("prompt", prompt)
			d.notifierMu.Lock()
			notifier := d.notifier
			d.notifierMu.Unlock()
			if notifier != nil {
				select {
				case notifySem <- struct{}{}:
					d.startBackground(func() {
						defer func() { <-notifySem }()
						if err := notifier.NotifyPrompt(prompt); err != nil {
							log.Printf("warning: sending prompt notification: %v", err)
						}
					})
				default:
					log.Printf("warning: dropping prompt notification: notifier busy")
				}
			}
		}
	}
}

// parseAuditEvent parses an audit_event struct from the BPF ring buffer.
// Layout: tgid(0-3), tid(4-7), uid(8-11), dev(12-15), inode(16-23), decision(24-27), comm(28-43), path(44-299).
// BPF tgid = userspace PID (stored in Event.PID), BPF tid = kernel thread ID (stored in Event.TGID).
func parseAuditEvent(data []byte) events.Event {
	if len(data) < 44 {
		return events.Event{}
	}
	pid := nativeEndian.Uint32(data[0:4])
	tgid := nativeEndian.Uint32(data[4:8])
	uid := nativeEndian.Uint32(data[8:12])
	dev := nativeEndian.Uint32(data[12:16])
	inode := nativeEndian.Uint64(data[16:24])
	decision := nativeEndian.Uint32(data[24:28])
	comm := nullTermString(data[28:44])

	var filePath string
	if len(data) >= 300 {
		filePath = nullTermString(data[44:300])
	}

	return events.Event{
		PID:      pid,
		TGID:     tgid,
		UID:      uid,
		Dev:      dev,
		Inode:    inode,
		Comm:     comm,
		FilePath: filePath,
		Decision: bpfDecisionName(uint8(decision)),
	}
}

func parseNetworkEvent(data []byte) events.Event {
	if len(data) < 52 {
		return events.Event{Type: events.NetworkConnect}
	}
	pid := nativeEndian.Uint32(data[0:4])
	tgid := nativeEndian.Uint32(data[4:8])
	uid := nativeEndian.Uint32(data[8:12])
	decision := nativeEndian.Uint32(data[12:16])
	family := nativeEndian.Uint16(data[16:18])
	port := nativeEndian.Uint16(data[18:20])
	addr := data[20:36]
	comm := nullTermString(data[36:52])

	destIP := ""
	switch family {
	case 2:
		destIP = netip.AddrFrom4([4]byte(addr[:4])).String()
	case 10:
		destIP = netip.AddrFrom16([16]byte(addr[:16])).Unmap().String()
	}

	return events.Event{
		Type:            events.NetworkConnect,
		PID:             pid,
		TGID:            tgid,
		UID:             uid,
		Comm:            comm,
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
	if len(data) < 302 {
		return dnsLookupEvent{}
	}
	pid := nativeEndian.Uint32(data[0:4])
	tgid := nativeEndian.Uint32(data[4:8])
	uid := nativeEndian.Uint32(data[8:12])
	family := nativeEndian.Uint16(data[12:14])
	addrBytes := data[14:30]

	addr := netip.Addr{}
	switch family {
	case 2:
		addr = netip.AddrFrom4([4]byte(addrBytes[:4]))
	case 10:
		addr = netip.AddrFrom16([16]byte(addrBytes[:16])).Unmap()
	}

	return dnsLookupEvent{
		PID:     pid,
		TGID:    tgid,
		UID:     uid,
		Host:    nullTermString(data[30:286]),
		Comm:    nullTermString(data[286:302]),
		Address: addr,
	}
}

func parseCreateEvent(data []byte) events.Event {
	e, _ := parseCreateEventWithDFD(data)
	return e
}

func parseCreateEventWithDFD(data []byte) (events.Event, int32) {
	if len(data) < 284 {
		return events.Event{Type: events.FileCreate, Decision: "allowed"}, int32(-100)
	}
	pid := nativeEndian.Uint32(data[0:4])
	tgid := nativeEndian.Uint32(data[4:8])
	uid := nativeEndian.Uint32(data[8:12])

	dfd := int32(-100)
	if len(data) >= 288 {
		dfd = int32(nativeEndian.Uint32(data[284:288]))
	}

	return events.Event{
		Type:     events.FileCreate,
		PID:      pid,
		TGID:     tgid,
		UID:      uid,
		FilePath: nullTermString(data[12:268]),
		Comm:     nullTermString(data[268:284]),
		Decision: "allowed",
	}, dfd
}

func parseForkEvent(data []byte) (parentTGID, childTGID uint32) {
	if len(data) < 8 {
		return 0, 0
	}
	return nativeEndian.Uint32(data[0:4]), nativeEndian.Uint32(data[4:8])
}

func bpfDecisionName(decision uint8) string {
	switch decision {
	case bpf.DecisionAllow, bpf.DecisionAllowNoTaint:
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

func (d *Daemon) isWatchedOrPolicyHost(host string) bool {
	host = normalizeObservedHostname(host)
	if host == "" {
		return false
	}

	d.networkWatchMu.RLock()
	_, watched := d.networkWatchHosts[host]
	_, policy := d.policyHosts[host]
	hasPolicyCache := d.policyHosts != nil
	d.networkWatchMu.RUnlock()
	if watched || policy {
		return true
	}
	if hasPolicyCache || d.store == nil {
		return false
	}
	wl := d.store.Get()
	for _, resource := range collectNetworkWatchResources(wl) {
		entryHost, _, ok := watchlist.ParseNetworkResource(resource)
		if ok && normalizeObservedHostname(entryHost) == host {
			return true
		}
	}
	return false
}

const dnsLookupRefreshCooldown = 5 * time.Second

func (d *Daemon) enqueueObservedHostnameLookup(ctx context.Context, pid uint32, host string, reportedAddrs []netip.Addr, when time.Time) {
	host = normalizeObservedHostname(host)
	if host == "" {
		return
	}

	cache := d.ensureHostnameLookupCache()
	if pid != 0 && len(reportedAddrs) > 0 {
		cache.StoreProcessLookup(pid, host, reportedAddrs, when)
	}

	if !d.isWatchedOrPolicyHost(host) {
		return
	}

	d.dnsRefreshMu.Lock()
	if d.dnsRefreshInFlight == nil {
		d.dnsRefreshInFlight = make(map[string]struct{})
	}
	if d.dnsRefreshLastAt == nil {
		d.dnsRefreshLastAt = make(map[string]time.Time)
	}
	if d.dnsRefreshSem == nil {
		d.dnsRefreshSem = make(chan struct{}, 4)
	}
	if _, busy := d.dnsRefreshInFlight[host]; busy {
		d.dnsRefreshMu.Unlock()
		return
	}
	if lastAt, ok := d.dnsRefreshLastAt[host]; ok && !when.Before(lastAt) && when.Sub(lastAt) < dnsLookupRefreshCooldown {
		d.dnsRefreshMu.Unlock()
		if pid != 0 && !d.EnforcementPaused() {
			if cached := cache.LookupHost(host, when); len(cached) > 0 {
				d.syncDNSLookupPolicies(pid, host, cached, when)
			}
		}
		return
	}
	select {
	case d.dnsRefreshSem <- struct{}{}:
	default:
		d.dnsRefreshMu.Unlock()
		return
	}
	d.dnsRefreshInFlight[host] = struct{}{}
	d.dnsRefreshMu.Unlock()

	hadReported := len(reportedAddrs) > 0
	d.startBackground(func() {
		defer func() {
			d.dnsRefreshMu.Lock()
			delete(d.dnsRefreshInFlight, host)
			if len(d.dnsRefreshLastAt) >= 2048 {
				clear(d.dnsRefreshLastAt)
			}
			d.dnsRefreshLastAt[host] = time.Now()
			d.dnsRefreshMu.Unlock()
			<-d.dnsRefreshSem
		}()

		if ctx.Err() != nil {
			return
		}
		d.refreshObservedHostname(pid, host, hadReported, when)
	})
}

func (d *Daemon) refreshObservedHostname(pid uint32, host string, hadReported bool, when time.Time) {
	trustedAddrs := d.freshResolveHostname(host, when)
	if len(trustedAddrs) == 0 {
		return
	}
	if pid != 0 && !hadReported {
		d.ensureHostnameLookupCache().StoreProcessLookup(pid, host, trustedAddrs, when)
	}

	d.extendNetworkWatchForLookup(host, trustedAddrs)
	if d.EnforcementPaused() {
		return
	}
	d.syncObservedExecutablePolicies(host, trustedAddrs)
	if pid != 0 {
		d.syncDNSLookupPolicies(pid, host, trustedAddrs, when)
	}
}

// observeHostnameLookup handles DNS lookup events emitted from processes.
// Untrusted process-reported IPs are stored ONLY for per-PID observability and
// MUST NEVER populate global hostname caches, network_watchlist, or BPF allow
// policies. For watched or policy-bearing hosts, the daemon re-resolves the
// hostname itself via trusted DNS and installs only daemon-resolved IPs.
func (d *Daemon) observeHostnameLookup(pid uint32, host string, reportedAddrs []netip.Addr, when time.Time) {
	host = normalizeObservedHostname(host)
	if host == "" {
		return
	}

	cache := d.ensureHostnameLookupCache()
	if pid != 0 && len(reportedAddrs) > 0 {
		cache.StoreProcessLookup(pid, host, reportedAddrs, when)
	}

	if !d.isWatchedOrPolicyHost(host) {
		return
	}

	d.refreshObservedHostname(pid, host, len(reportedAddrs) > 0, when)
}

// syncDNSLookupPolicies sets per-PID network policies for a process that just
// resolved a watched hostname. This closes the race where the exec event
// hasn't been processed yet but the process is about to connect.
func (d *Daemon) syncDNSLookupPolicies(pid uint32, host string, addrs []netip.Addr, when time.Time) {
	if d.getLoader() == nil || d.store == nil || d.EnforcementPaused() {
		return
	}

	host = normalizeObservedHostname(host)
	if host == "" {
		return
	}

	exe := d.resolveStrictExecutable(pid)
	wl := d.store.Get()

	for _, item := range collectOrderedNetworkRules(wl, exe) {
		entryHost, entryPort, ok := watchlist.ParseNetworkResource(item.resource)
		if !ok || normalizeObservedHostname(entryHost) != host {
			continue
		}
		rule := item.rule
		if winning, found := d.store.LookupRule(exe, "network", item.resource); found {
			rule = winning
		}
		decision, ok := ruleDecisionValue(rule.Decision)
		if !ok {
			continue
		}
		for _, addr := range addrs {
			family, ok := networkFamily(addr.String())
			if !ok {
				continue
			}
			if err := d.setNetworkPolicyForPID(pid, family, addr.String(), entryPort, decision); err != nil {
				log.Printf("warning: setting DNS-triggered network policy for pid %d: %v", pid, err)
			}
		}
	}
}

const dnsLookupTimeout = 1500 * time.Millisecond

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
	ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
	defer cancel()
	addrs, err := d.dnsResolver.LookupNetIP(ctx, "ip", host)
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
		ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
		addrs, err := d.dnsResolver.LookupNetIP(ctx, "ip", host)
		cancel()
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
		results := make([][]netip.Addr, len(d.seedResolvers))
		var wg sync.WaitGroup
		for i, resolver := range d.seedResolvers {
			if resolver == nil {
				continue
			}
			wg.Add(1)
			go func(idx int, res taint.NetIPResolver) {
				defer wg.Done()
				ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
				defer cancel()
				addrs, err := res.LookupNetIP(ctx, "ip", host)
				if err != nil || len(addrs) == 0 {
					return
				}
				results[idx] = addrs
			}(i, resolver)
		}
		wg.Wait()

		added := 0
		for _, addrs := range results {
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
		}
		if len(merged) == 0 {
			break
		}
		if added == 0 {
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
		}
	}
	if !ok {
		return
	}
	e.DestinationHost = host
}

// matchWatchlistHostnameByIP checks in-memory DNS cache entries for watched
// hostnames matching ip in O(1), and schedules bounded async forward/PTR DNS
// enrichment on cache misses so the BPF ringbuf reader never blocks.
func (d *Daemon) matchWatchlistHostnameByIP(ip string, port uint16, when time.Time) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	addr = addr.Unmap()

	var hosts []string
	d.networkWatchMu.RLock()
	hasWatchCache := d.networkWatchHosts != nil
	if hasWatchCache {
		for host, ports := range d.networkWatchHosts {
			if _, ok := ports[0]; ok {
				hosts = append(hosts, host)
				continue
			}
			if _, ok := ports[port]; ok {
				hosts = append(hosts, host)
			}
		}
	}
	d.networkWatchMu.RUnlock()

	if !hasWatchCache {
		wl := d.store.Get()
		for _, entry := range wl.Network {
			host, entryPort, ok := watchlist.ParseNetworkResource(entry.Destination)
			if !ok || (entryPort != 0 && entryPort != port) {
				continue
			}
			if net.ParseIP(host) != nil {
				continue
			}
			hosts = append(hosts, host)
		}
	}
	if len(hosts) == 0 {
		return ""
	}

	cache := d.ensureHostnameLookupCache()
	for _, host := range hosts {
		if cache.ContainsHostAddr(host, addr, when) {
			return host
		}
	}

	d.enqueueNetworkIPEnrichment(ip, addr, hosts, when)
	return ""
}

func (d *Daemon) forwardConfirmHostIP(ctx context.Context, host string, addr netip.Addr) bool {
	res := d.trustedDNSResolver
	if res == nil {
		res = d.dnsResolver
	}
	if res == nil {
		return false
	}
	addrs, err := res.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return false
	}
	target := addr.Unmap()
	for _, candidate := range addrs {
		if candidate.Unmap() == target {
			return true
		}
	}
	return false
}

func (d *Daemon) enqueueNetworkIPEnrichment(ip string, addr netip.Addr, hosts []string, when time.Time) {
	d.ipEnrichMu.Lock()
	if d.ipEnrichInFlight == nil {
		d.ipEnrichInFlight = make(map[string]struct{})
	}
	if d.ipEnrichSem == nil {
		d.ipEnrichSem = make(chan struct{}, 4)
	}
	if _, busy := d.ipEnrichInFlight[ip]; busy {
		d.ipEnrichMu.Unlock()
		return
	}
	select {
	case d.ipEnrichSem <- struct{}{}:
	default:
		d.ipEnrichMu.Unlock()
		return
	}
	d.ipEnrichInFlight[ip] = struct{}{}
	d.ipEnrichWG.Add(1)
	d.ipEnrichMu.Unlock()

	hostsCopy := append([]string(nil), hosts...)
	parentCtx := d.backgroundParentContext()
	go func() {
		defer d.ipEnrichWG.Done()
		defer func() {
			d.ipEnrichMu.Lock()
			delete(d.ipEnrichInFlight, ip)
			d.ipEnrichMu.Unlock()
			<-d.ipEnrichSem
		}()

		for _, host := range hostsCopy {
			if parentCtx.Err() != nil {
				return
			}
			addrs := d.freshResolveHostname(host, when)
			for _, a := range addrs {
				if a == addr {
					return
				}
			}
		}

		ptrCtx, cancel := context.WithTimeout(parentCtx, 2*time.Second)
		defer cancel()
		lookupAddr := d.ptrLookup
		if lookupAddr == nil {
			lookupAddr = net.DefaultResolver.LookupAddr
		}
		names, err := lookupAddr(ptrCtx, ip)
		if err != nil || len(names) == 0 {
			return
		}
		for _, name := range names {
			name = normalizeObservedHostname(name)
			if name == "" {
				continue
			}
			for _, host := range hostsCopy {
				normHost := normalizeObservedHostname(host)
				if normHost == "" {
					continue
				}
				if name == normHost || strings.HasSuffix(name, "."+normHost) {
					// Strict Forward-Confirmed Reverse DNS (FCrDNS): never trust
					// an unverified PTR record unless trusted forward DNS maps
					// the PTR hostname back to addr, and keep PTR enrichments
					// isolated in the display-only cache so subdomains cannot
					// promote IPs into trusted BPF policy resolution.
					if !d.forwardConfirmHostIP(ptrCtx, name, addr) {
						continue
					}
					d.ensureHostnameLookupCache().StoreDisplayLookup(normHost, []netip.Addr{addr}, when)
					return
				}
			}
		}
	}()
}

func (d *Daemon) ensureHostnameLookupCache() *hostnameLookupCache {
	d.hostnameLookupsMu.Lock()
	defer d.hostnameLookupsMu.Unlock()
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

func (d *Daemon) snapshotNetworkWatchCache() map[networkWatchCacheKey]struct{} {
	d.networkWatchMu.RLock()
	defer d.networkWatchMu.RUnlock()

	out := make(map[networkWatchCacheKey]struct{}, len(d.networkWatchCache))
	for key := range d.networkWatchCache {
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

func (d *Daemon) shouldResyncPromptedNetworkProcesses(when time.Time) bool {
	d.promptedNetworkMu.RLock()
	defer d.promptedNetworkMu.RUnlock()
	if len(d.promptedNetworkProcesses) == 0 {
		return false
	}
	if d.networkResyncPending {
		return true
	}
	for _, state := range d.promptedNetworkProcesses {
		for _, policy := range state.ephemeralPolicies {
			if !policy.expires.After(when) {
				return true
			}
		}
	}
	return false
}

func (d *Daemon) clearPromptedNetworkResyncPending() {
	d.promptedNetworkMu.Lock()
	defer d.promptedNetworkMu.Unlock()
	d.networkResyncPending = false
}

func (d *Daemon) resyncPromptedNetworkProcesses(when time.Time) error {
	loader := d.getLoader()
	if loader == nil {
		return nil
	}

	for pid, state := range d.snapshotPromptedNetworkProcesses() {
		if !processExists(pid) {
			d.deletePromptedNetworkProcess(pid)
			continue
		}
		if err := d.deleteTrackedNetworkPoliciesForPID(pid); err != nil {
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
	if d.getLoader() == nil || len(policies) == 0 {
		return nil
	}

	paused := d.EnforcementPaused()
	kept := make([]ephemeralPromptedNetworkPolicy, 0, len(policies))
	for _, policy := range policies {
		if !policy.expires.After(when) {
			continue
		}
		if !paused {
			for _, target := range policy.targets {
				if err := d.setNetworkPolicyForPID(pid, target.family, target.ip, target.port, policy.decision); err != nil {
					log.Printf("warning: reapplying prompted network policy for pid %d: %v", pid, err)
				}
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

func buildPolicyHosts(wl watchlist.Watchlist) map[string]struct{} {
	hosts := make(map[string]struct{})
	for _, resource := range collectNetworkWatchResources(wl) {
		entryHost, _, ok := watchlist.ParseNetworkResource(resource)
		if !ok {
			continue
		}
		if _, ok := networkFamily(entryHost); ok {
			continue
		}
		entryHost = normalizeObservedHostname(entryHost)
		if entryHost != "" {
			hosts[entryHost] = struct{}{}
		}
	}
	return hosts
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
	case bpf.DecisionAllow, bpf.DecisionAllowNoTaint:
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

func executableIdentityWithManager(manager *watchlist.Manager, path string) (uint32, uint64, bool) {
	if manager != nil {
		if entry, ok := manager.ResolveSinglePath(path); ok {
			return entry.Dev, entry.Inode, true
		}
	}

	info, err := os.Stat(path)
	if err != nil {
		return 0, 0, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return watchlist.KernelDevFromStat(uint64(stat.Dev)), stat.Ino, true
}

func executableIdentity(path string) (uint32, uint64, bool) {
	return executableIdentityWithManager(watchlist.NewManager(userctx.RealHomeDir()), path)
}

func (d *Daemon) cachedExecutableIdentity(path string) (uint32, uint64, bool) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, 0, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return watchlist.KernelDevFromStat(uint64(stat.Dev)), stat.Ino, true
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
			if !ok || decision != bpf.DecisionDeny {
				continue
			}
			dev, inode, ok := d.cachedExecutableIdentity(executable)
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
		if !ok || decision != bpf.DecisionDeny {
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

func (d *Daemon) resolveHostnamePolicyTemplates(grouped map[hostnamePolicyPortsCacheKey][]bpf.HostPortDecision) map[hostnamePolicyTemplateCacheKey]uint8 {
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

func (d *Daemon) syncObservedExecutablePolicies(host string, addrs []netip.Addr) {
	loader := d.getLoader()
	if loader == nil || d.store == nil || d.EnforcementPaused() {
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
			dev, inode, ok = d.cachedExecutableIdentity(lookupExecutable)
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
			if err := loader.SetExecutableNetworkPolicy(key.dev, key.inode, key.family, key.ip, key.port, decision); err != nil {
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

	var missing []networkWatchCacheKey
	d.networkWatchMu.RLock()
	ports := d.networkWatchHosts[host]
	if len(ports) > 0 {
		for _, addr := range addrs {
			ipStr := addr.String()
			family, ok := networkFamily(ipStr)
			if !ok {
				continue
			}
			for port := range ports {
				key := networkWatchCacheKey{
					family: family,
					ip:     ipStr,
					port:   port,
				}
				if _, exists := d.networkWatchCache[key]; !exists {
					missing = append(missing, key)
				}
			}
		}
	}
	d.networkWatchMu.RUnlock()

	if len(missing) == 0 {
		return
	}

	loader := d.getLoader()
	added := make([]networkWatchCacheKey, 0, len(missing))
	for _, key := range missing {
		if loader != nil {
			if err := loader.SetNetworkWatch(key.family, key.ip, key.port); err != nil {
				log.Printf("warning: extending network watch for %s: %v", watchlist.FormatNetworkResource(host, key.port), err)
				continue
			}
		}
		added = append(added, key)
	}

	if len(added) == 0 {
		return
	}

	d.networkWatchMu.Lock()
	if d.networkWatchCache == nil {
		d.networkWatchCache = make(map[networkWatchCacheKey]struct{})
	}
	for _, key := range added {
		d.networkWatchCache[key] = struct{}{}
	}
	d.networkWatchMu.Unlock()
}

func isMissingBPFMapKeyError(err error) bool {
	return errors.Is(err, ebpf.ErrKeyNotExist) || strings.Contains(err.Error(), "key does not exist")
}

// resolveAuditFilePath returns the cached watchlist path for (dev, inode) if
// present; otherwise it caches and returns kernelPath (resolved in BPF via
// bpf_d_path), falling back to "inode:dev:ino" if unavailable.
func (d *Daemon) resolveAuditFilePath(dev uint32, inode uint64, kernelPath string) string {
	key := newInodeCacheKey(dev, inode)
	d.inodeMu.RLock()
	path, ok := d.inodeCache[key]
	d.inodeMu.RUnlock()
	if ok {
		return path
	}

	kernelPath = strings.TrimSpace(kernelPath)
	if kernelPath != "" {
		cleanPath := filepath.Clean(kernelPath)
		d.inodeMu.Lock()
		if d.inodeCache == nil {
			d.inodeCache = make(map[inodeCacheKey]string)
		}
		if existing, exists := d.inodeCache[key]; exists {
			d.inodeMu.Unlock()
			return existing
		}
		d.inodeCache[key] = cleanPath
		d.inodeMu.Unlock()
		return cleanPath
	}

	return fmt.Sprintf("inode:%d:%d", dev, inode)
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

func (d *Daemon) snapshotBackgroundInodes() map[inodeCacheKey]string {
	d.inodeMu.RLock()
	defer d.inodeMu.RUnlock()

	snapshot := make(map[inodeCacheKey]string, len(d.backgroundInodes))
	for key, path := range d.backgroundInodes {
		snapshot[key] = path
	}
	return snapshot
}
