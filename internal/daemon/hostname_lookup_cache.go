package daemon

import (
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxCachedHosts    = 2048
	defaultMaxAddrsPerHost   = 64
	defaultMaxCachedPIDs     = 4096
	defaultMaxEntriesPerPID  = 64
	defaultMaxAddrsPerPIDRec = 16
	defaultPurgeInterval     = 30 * time.Second
)

type hostnameLookupCache struct {
	mu               sync.Mutex
	ttl              time.Duration
	purgeInterval    time.Duration
	lastPurge        time.Time
	maxHosts         int
	maxAddrsPerHost  int
	maxPIDs          int
	maxEntriesPerPID int
	byHost           map[string]hostLookupRecord
	byDisplayHost    map[string]hostLookupRecord
	byPID            map[uint32][]pidLookupEntry
}

type hostLookupRecord struct {
	addrs      map[netip.Addr]time.Time
	lastSeenAt time.Time
}

type pidLookupEntry struct {
	host       string
	addrs      []netip.Addr
	observedAt time.Time
}

func newHostnameLookupCache(ttl time.Duration) *hostnameLookupCache {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	purgeInterval := defaultPurgeInterval
	if ttl/2 < purgeInterval {
		purgeInterval = ttl / 2
	}
	if purgeInterval <= 0 {
		purgeInterval = time.Millisecond
	}
	return &hostnameLookupCache{
		ttl:              ttl,
		purgeInterval:    purgeInterval,
		maxHosts:         defaultMaxCachedHosts,
		maxAddrsPerHost:  defaultMaxAddrsPerHost,
		maxPIDs:          defaultMaxCachedPIDs,
		maxEntriesPerPID: defaultMaxEntriesPerPID,
		byHost:           make(map[string]hostLookupRecord),
		byDisplayHost:    make(map[string]hostLookupRecord),
		byPID:            make(map[uint32][]pidLookupEntry),
	}
}

// StoreLookup records trusted daemon-resolved IPs for host in the global cache
// and, if pid != 0, stores only the addrs from this lookup in the per-PID cache.
func (c *hostnameLookupCache) StoreLookup(pid uint32, host string, addrs []netip.Addr, when time.Time) {
	host = normalizeObservedHostname(host)
	addrs = normalizeLookupAddrs(addrs)
	if host == "" || len(addrs) == 0 {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.maybePurgeLocked(when)
	c.storeHostRecordLocked(c.byHost, host, addrs, when)
	if pid != 0 {
		c.storeProcessLookupLocked(pid, host, addrs, when)
	}
}

// StoreDisplayLookup records display-only hostname mappings (such as FCrDNS
// reverse-DNS enrichments) in a separate bounded map that is NEVER consulted
// for BPF policy generation (LookupHost / resolveObservedHostname).
func (c *hostnameLookupCache) StoreDisplayLookup(host string, addrs []netip.Addr, when time.Time) {
	host = normalizeObservedHostname(host)
	addrs = normalizeLookupAddrs(addrs)
	if host == "" || len(addrs) == 0 {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.maybePurgeLocked(when)
	if c.byDisplayHost == nil {
		c.byDisplayHost = make(map[string]hostLookupRecord)
	}
	c.storeHostRecordLocked(c.byDisplayHost, host, addrs, when)
}

// StoreProcessLookup records per-PID observability only without modifying the
// global trusted byHost map. Used for untrusted process DNS lookup events.
func (c *hostnameLookupCache) StoreProcessLookup(pid uint32, host string, addrs []netip.Addr, when time.Time) {
	if pid == 0 {
		return
	}
	host = normalizeObservedHostname(host)
	addrs = normalizeLookupAddrs(addrs)
	if host == "" || len(addrs) == 0 {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.maybePurgeLocked(when)
	c.storeProcessLookupLocked(pid, host, addrs, when)
}

func (c *hostnameLookupCache) storeHostRecordLocked(target map[string]hostLookupRecord, host string, addrs []netip.Addr, when time.Time) {
	rec, exists := target[host]
	if !exists {
		if len(target) >= c.maxHosts {
			c.purgeLocked(when)
			c.lastPurge = when
		}
		for len(target) >= c.maxHosts {
			evictOldestHostFrom(target)
		}
		rec = hostLookupRecord{
			addrs: make(map[netip.Addr]time.Time, len(addrs)),
		}
	} else {
		// Prune expired IPs without refreshing surviving older IPs.
		for a, ts := range rec.addrs {
			if when.Sub(ts) >= c.ttl {
				delete(rec.addrs, a)
			}
		}
	}

	for _, a := range addrs {
		rec.addrs[a] = when
	}
	for len(rec.addrs) > c.maxAddrsPerHost {
		evictOldestAddr(rec.addrs)
	}
	rec.lastSeenAt = when
	target[host] = rec
}

func (c *hostnameLookupCache) storeProcessLookupLocked(pid uint32, host string, addrs []netip.Addr, when time.Time) {
	if _, exists := c.byPID[pid]; !exists {
		if len(c.byPID) >= c.maxPIDs {
			c.purgeLocked(when)
			c.lastPurge = when
		}
		for len(c.byPID) >= c.maxPIDs {
			c.evictOldestPIDLocked()
		}
	}

	copiedAddrs := addrs
	if len(copiedAddrs) > defaultMaxAddrsPerPIDRec {
		copiedAddrs = copiedAddrs[:defaultMaxAddrsPerPIDRec]
	}
	storedAddrs := make([]netip.Addr, len(copiedAddrs))
	copy(storedAddrs, copiedAddrs)

	entries := prunePIDEntries(c.byPID[pid], when, c.ttl)
	entries = append(entries, pidLookupEntry{
		host:       host,
		addrs:      storedAddrs,
		observedAt: when,
	})
	if len(entries) > c.maxEntriesPerPID {
		excess := len(entries) - c.maxEntriesPerPID
		copy(entries, entries[excess:])
		clear(entries[c.maxEntriesPerPID:])
		entries = entries[:c.maxEntriesPerPID]
	}
	c.byPID[pid] = entries
}

func (c *hostnameLookupCache) LookupHost(host string, when time.Time) []netip.Addr {
	return c.lookupHostIn(c.byHost, host, when)
}

// LookupDisplayHost returns non-expired display-only IPs (e.g. FCrDNS PTR
// enrichments) for host without exposing them to LookupHost.
func (c *hostnameLookupCache) LookupDisplayHost(host string, when time.Time) []netip.Addr {
	return c.lookupHostIn(c.byDisplayHost, host, when)
}

func (c *hostnameLookupCache) lookupHostIn(target map[string]hostLookupRecord, host string, when time.Time) []netip.Addr {
	host = normalizeObservedHostname(host)
	if host == "" {
		return nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.maybePurgeLocked(when)
	rec, ok := target[host]
	if !ok {
		return nil
	}
	out := make([]netip.Addr, 0, len(rec.addrs))
	for addr, ts := range rec.addrs {
		if when.Sub(ts) >= c.ttl {
			delete(rec.addrs, addr)
			continue
		}
		out = append(out, addr)
	}
	if len(out) == 0 {
		delete(target, host)
		return nil
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Compare(out[j]) < 0
	})
	return out
}

// ContainsHostAddr reports whether addr is a non-expired cached IP for host
// in either the trusted or display-only lookup maps.
func (c *hostnameLookupCache) ContainsHostAddr(host string, addr netip.Addr, when time.Time) bool {
	host = normalizeObservedHostname(host)
	addr = addr.Unmap()
	if host == "" || !addr.IsValid() {
		return false
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.maybePurgeLocked(when)
	return c.containsHostAddrLocked(c.byHost, host, addr, when) ||
		c.containsHostAddrLocked(c.byDisplayHost, host, addr, when)
}

func (c *hostnameLookupCache) containsHostAddrLocked(target map[string]hostLookupRecord, host string, addr netip.Addr, when time.Time) bool {
	rec, ok := target[host]
	if !ok {
		return false
	}
	ts, ok := rec.addrs[addr]
	if !ok {
		return false
	}
	if when.Sub(ts) >= c.ttl {
		delete(rec.addrs, addr)
		if len(rec.addrs) == 0 {
			delete(target, host)
		}
		return false
	}
	return true
}

func (c *hostnameLookupCache) MatchProcessIP(pid uint32, ip string, when time.Time) (string, bool) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return "", false
	}
	addr = addr.Unmap()

	c.mu.Lock()
	defer c.mu.Unlock()

	c.maybePurgeLocked(when)
	entries, ok := c.byPID[pid]
	if !ok {
		return "", false
	}
	for i := len(entries) - 1; i >= 0; i-- {
		if when.Sub(entries[i].observedAt) >= c.ttl {
			continue
		}
		for _, candidate := range entries[i].addrs {
			if candidate == addr {
				return entries[i].host, true
			}
		}
	}
	return "", false
}

// HasPID reports whether pid has any cached per-PID DNS observability entries.
func (c *hostnameLookupCache) HasPID(pid uint32) bool {
	if c == nil || pid == 0 {
		return false
	}
	c.mu.Lock()
	_, ok := c.byPID[pid]
	c.mu.Unlock()
	return ok
}

// RemovePID clears all cached per-PID DNS observability entries for pid.
func (c *hostnameLookupCache) RemovePID(pid uint32) {
	if c == nil || pid == 0 {
		return
	}
	c.mu.Lock()
	delete(c.byPID, pid)
	c.mu.Unlock()
}

func (c *hostnameLookupCache) maybePurgeLocked(now time.Time) {
	if c.lastPurge.IsZero() {
		c.lastPurge = now
		return
	}
	if now.Sub(c.lastPurge) < c.purgeInterval {
		return
	}
	c.purgeLocked(now)
	c.lastPurge = now
}

func (c *hostnameLookupCache) purgeLocked(now time.Time) {
	purgeHostMap(c.byHost, now, c.ttl)
	purgeHostMap(c.byDisplayHost, now, c.ttl)

	for pid, entries := range c.byPID {
		kept := prunePIDEntries(entries, now, c.ttl)
		if len(kept) == 0 {
			delete(c.byPID, pid)
			continue
		}
		c.byPID[pid] = kept
	}
}

func purgeHostMap(target map[string]hostLookupRecord, now time.Time, ttl time.Duration) {
	for host, rec := range target {
		for addr, ts := range rec.addrs {
			if now.Sub(ts) >= ttl {
				delete(rec.addrs, addr)
			}
		}
		if len(rec.addrs) == 0 {
			delete(target, host)
		}
	}
}

func prunePIDEntries(entries []pidLookupEntry, now time.Time, ttl time.Duration) []pidLookupEntry {
	if len(entries) == 0 {
		return entries
	}
	kept := entries[:0]
	for _, entry := range entries {
		if now.Sub(entry.observedAt) < ttl {
			kept = append(kept, entry)
		}
	}
	if len(kept) < len(entries) {
		clear(entries[len(kept):])
	}
	return kept
}

func evictOldestHostFrom(target map[string]hostLookupRecord) {
	var (
		oldestHost string
		oldestTime time.Time
		found      bool
	)
	for host, rec := range target {
		if !found || rec.lastSeenAt.Before(oldestTime) {
			oldestHost = host
			oldestTime = rec.lastSeenAt
			found = true
		}
	}
	if found {
		delete(target, oldestHost)
	}
}

func (c *hostnameLookupCache) evictOldestPIDLocked() {
	var (
		oldestPID  uint32
		oldestTime time.Time
		found      bool
	)
	for pid, entries := range c.byPID {
		var latest time.Time
		if len(entries) > 0 {
			latest = entries[len(entries)-1].observedAt
		}
		if !found || latest.Before(oldestTime) {
			oldestPID = pid
			oldestTime = latest
			found = true
		}
	}
	if found {
		delete(c.byPID, oldestPID)
	}
}

func evictOldestAddr(addrs map[netip.Addr]time.Time) {
	var (
		oldestAddr netip.Addr
		oldestTime time.Time
		found      bool
	)
	for addr, ts := range addrs {
		if !found || ts.Before(oldestTime) {
			oldestAddr = addr
			oldestTime = ts
			found = true
		}
	}
	if found {
		delete(addrs, oldestAddr)
	}
}

func normalizeObservedHostname(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimSuffix(host, ".")
	return host
}

func normalizeLookupAddrs(addrs []netip.Addr) []netip.Addr {
	if len(addrs) == 0 {
		return nil
	}
	if len(addrs) == 1 {
		addr := addrs[0].Unmap()
		if !addr.IsValid() {
			return nil
		}
		return []netip.Addr{addr}
	}
	seen := make(map[netip.Addr]struct{}, len(addrs))
	out := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		addr = addr.Unmap()
		if !addr.IsValid() {
			continue
		}
		if _, ok := seen[addr]; ok {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	return out
}
