package daemon

import (
	"net/netip"
	"strings"
	"sync"
	"time"
)

type hostnameLookupCache struct {
	mu     sync.Mutex
	ttl    time.Duration
	byHost map[string]hostnameLookupEntry
	byPID  map[uint32][]hostnameLookupEntry
}

type hostnameLookupEntry struct {
	host       string
	addrs      []netip.Addr
	observedAt time.Time
}

func newHostnameLookupCache(ttl time.Duration) *hostnameLookupCache {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return &hostnameLookupCache{
		ttl:    ttl,
		byHost: make(map[string]hostnameLookupEntry),
		byPID:  make(map[uint32][]hostnameLookupEntry),
	}
}

func (c *hostnameLookupCache) StoreLookup(pid uint32, host string, addrs []netip.Addr, when time.Time) {
	host = normalizeObservedHostname(host)
	addrs = normalizeLookupAddrs(addrs)
	if host == "" || len(addrs) == 0 {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.purgeLocked(when)

	entry := hostnameLookupEntry{
		host:       host,
		addrs:      addrs,
		observedAt: when,
	}
	// Merge with existing entry so IPs from previous lookups are retained.
	// DNS round-robin and CDN load balancing return different subsets of IPs
	// across lookups; merging ensures we recognise all of them.
	if existing, ok := c.byHost[host]; ok {
		seen := make(map[netip.Addr]struct{}, len(entry.addrs))
		for _, a := range entry.addrs {
			seen[a] = struct{}{}
		}
		for _, a := range existing.addrs {
			if _, ok := seen[a]; !ok {
				entry.addrs = append(entry.addrs, a)
			}
		}
	}
	c.byHost[host] = entry
	if pid != 0 {
		c.byPID[pid] = append(c.byPID[pid], entry)
	}
}

func (c *hostnameLookupCache) LookupHost(host string, when time.Time) []netip.Addr {
	host = normalizeObservedHostname(host)
	if host == "" {
		return nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.purgeLocked(when)
	entry, ok := c.byHost[host]
	if !ok {
		return nil
	}
	return append([]netip.Addr(nil), entry.addrs...)
}

func (c *hostnameLookupCache) MatchProcessIP(pid uint32, ip string, when time.Time) (string, bool) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return "", false
	}
	addr = addr.Unmap()

	c.mu.Lock()
	defer c.mu.Unlock()

	c.purgeLocked(when)
	entries := c.byPID[pid]
	for i := len(entries) - 1; i >= 0; i-- {
		for _, candidate := range entries[i].addrs {
			if candidate == addr {
				return entries[i].host, true
			}
		}
	}
	return "", false
}

func (c *hostnameLookupCache) purgeLocked(now time.Time) {
	for host, entry := range c.byHost {
		if now.Sub(entry.observedAt) >= c.ttl {
			delete(c.byHost, host)
		}
	}

	for pid, entries := range c.byPID {
		kept := entries[:0]
		for _, entry := range entries {
			if now.Sub(entry.observedAt) < c.ttl {
				kept = append(kept, entry)
			}
		}
		if len(kept) == 0 {
			delete(c.byPID, pid)
			continue
		}
		c.byPID[pid] = kept
	}
}

func normalizeObservedHostname(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimSuffix(host, ".")
	return host
}

func normalizeLookupAddrs(addrs []netip.Addr) []netip.Addr {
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
