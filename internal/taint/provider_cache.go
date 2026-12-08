package taint

import (
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	perDomainLookupTimeout = 5 * time.Second
	refreshMaxConcurrency  = 6
)

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this network"
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT / shared address space
	netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // RFC 1112 reserved / broadcast
	netip.MustParsePrefix("2001:db8::/32"),   // RFC 3849 IPv6 documentation
}

// NetIPResolver resolves hostnames to IP addresses.
type NetIPResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// ProviderCache maintains a refreshed hostname-to-provider ownership map.
type ProviderCache struct {
	mu              sync.RWMutex
	resolver        NetIPResolver
	providerDomains map[string][]string
	providerOrder   []string
	providerIPs     map[string]map[netip.Addr]struct{}
	domainIPs       map[string]map[netip.Addr]struct{}
}

// FallbackResolver tries multiple resolvers in order until one succeeds.
type FallbackResolver struct {
	resolvers []NetIPResolver
}

type aggregatingResolver struct {
	resolvers []NetIPResolver
}

// NewProviderCache constructs a provider cache from an injected resolver and
// provider-to-domain seed list.
func NewProviderCache(resolver NetIPResolver, providerDomains map[string][]string) *ProviderCache {
	clonedDomains := make(map[string][]string, len(providerDomains))
	providerOrder := make([]string, 0, len(providerDomains))
	for provider, domains := range providerDomains {
		cloned := make([]string, len(domains))
		copy(cloned, domains)
		clonedDomains[provider] = cloned
		providerOrder = append(providerOrder, provider)
	}
	slices.Sort(providerOrder)

	return &ProviderCache{
		resolver:        resolver,
		providerDomains: clonedDomains,
		providerOrder:   providerOrder,
		providerIPs:     make(map[string]map[netip.Addr]struct{}),
		domainIPs:       make(map[string]map[netip.Addr]struct{}),
	}
}

// NewFallbackResolver constructs a sequential resolver chain.
func NewFallbackResolver(resolvers ...NetIPResolver) NetIPResolver {
	return FallbackResolver{resolvers: resolvers}
}

func normalizeDNSServerAddr(server string) string {
	server = strings.TrimSpace(server)
	if server == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(server); err == nil {
		return server
	}
	host := strings.TrimPrefix(strings.TrimSuffix(server, "]"), "[")
	if host == "" {
		return ""
	}
	return net.JoinHostPort(host, "53")
}

// NewTrustedResolver constructs an aggregating resolver using explicit DNS servers.
func NewTrustedResolver(servers []string) NetIPResolver {
	resolvers := make([]NetIPResolver, 0, len(servers))
	for _, server := range servers {
		serverAddr := normalizeDNSServerAddr(server)
		if serverAddr == "" {
			continue
		}
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, dialNetwork, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, dialNetwork, serverAddr)
			},
		}
		resolvers = append(resolvers, r)
	}
	if len(resolvers) == 0 {
		return net.DefaultResolver
	}
	return aggregatingResolver{resolvers: resolvers}
}

func (r FallbackResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	var lastErr error
	for _, resolver := range r.resolvers {
		if resolver == nil {
			continue
		}
		addrs, err := resolver.LookupNetIP(ctx, network, host)
		if err == nil && len(addrs) > 0 {
			return addrs, nil
		}
		if err != nil {
			lastErr = err
		}
	}
	if lastErr == nil {
		if len(r.resolvers) == 0 {
			return nil, errors.New("no resolvers configured")
		}
		return nil, nil
	}
	return nil, lastErr
}

func (r aggregatingResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if len(r.resolvers) == 0 {
		return nil, errors.New("no resolvers configured")
	}

	type lookupResult struct {
		addrs []netip.Addr
		err   error
	}

	results := make([]lookupResult, len(r.resolvers))
	if len(r.resolvers) == 1 {
		results[0].addrs, results[0].err = r.resolvers[0].LookupNetIP(ctx, network, host)
	} else {
		var wg sync.WaitGroup
		wg.Add(len(r.resolvers))
		for i, resolver := range r.resolvers {
			go func(idx int, res NetIPResolver) {
				defer wg.Done()
				addrs, err := res.LookupNetIP(ctx, network, host)
				results[idx] = lookupResult{addrs: addrs, err: err}
			}(i, resolver)
		}
		wg.Wait()
	}

	var (
		lastErr error
		seen    = make(map[netip.Addr]struct{})
		out     []netip.Addr
	)
	for _, res := range results {
		if res.err != nil {
			lastErr = res.err
			continue
		}
		for _, addr := range res.addrs {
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
	}
	if len(out) > 0 {
		return out, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no resolvers configured")
	}
	return nil, lastErr
}

type resolverFuncAdapter func(ctx context.Context, network, host string) ([]netip.Addr, error)

func (f resolverFuncAdapter) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return f(ctx, network, host)
}

// Refresh resolves all configured domains and rebuilds the provider IP map.
// Non-public IPs are rejected. Single-domain failures preserve previous IPs for
// that domain while still updating healthy providers; an error is returned only
// if the resolver is nil or all configured domains fail.
func (c *ProviderCache) Refresh(ctx context.Context) error {
	if c.resolver == nil {
		return errors.New("provider cache resolver is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	c.mu.RLock()
	prevDomainIPs := c.domainIPs
	c.mu.RUnlock()

	type domainJob struct {
		provider string
		domain   string
	}
	type domainResult struct {
		resolved []netip.Addr
		err      error
	}

	var jobs []domainJob
	for _, provider := range c.providerOrder {
		for _, domain := range c.providerDomains[provider] {
			jobs = append(jobs, domainJob{provider: provider, domain: domain})
		}
	}

	results := make([]domainResult, len(jobs))
	if len(jobs) > 0 {
		workers := refreshMaxConcurrency
		if workers > len(jobs) {
			workers = len(jobs)
		}
		jobCh := make(chan int, len(jobs))
		for i := range jobs {
			jobCh <- i
		}
		close(jobCh)

		var wg sync.WaitGroup
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			go func() {
				defer wg.Done()
				for idx := range jobCh {
					domainCtx, cancel := context.WithTimeout(ctx, perDomainLookupTimeout)
					resolved, err := c.resolver.LookupNetIP(domainCtx, "ip", jobs[idx].domain)
					cancel()
					results[idx] = domainResult{resolved: resolved, err: err}
				}
			}()
		}
		wg.Wait()
	}

	nextProviderIPs := make(map[string]map[netip.Addr]struct{}, len(c.providerDomains))
	for _, provider := range c.providerOrder {
		nextProviderIPs[provider] = make(map[netip.Addr]struct{})
	}
	nextDomainIPs := make(map[string]map[netip.Addr]struct{}, len(jobs))
	var (
		errs           []error
		totalDomains   = len(jobs)
		succeededCount int
	)

	for i, job := range jobs {
		res := results[i]
		ips := nextProviderIPs[job.provider]
		if res.err != nil {
			errs = append(errs, res.err)
			log.Printf("warning: provider cache lookup failed for %s (%s): %v", job.provider, job.domain, res.err)
			if prev, ok := prevDomainIPs[job.domain]; ok {
				for addr := range prev {
					ips[addr] = struct{}{}
				}
				nextDomainIPs[job.domain] = prev
			}
			continue
		}
		succeededCount++
		domainSet := make(map[netip.Addr]struct{}, len(res.resolved))
		for _, addr := range res.resolved {
			addr = addr.Unmap()
			if !isPublicAddr(addr) {
				continue
			}
			domainSet[addr] = struct{}{}
			ips[addr] = struct{}{}
		}
		nextDomainIPs[job.domain] = domainSet
	}

	c.mu.Lock()
	c.providerIPs = nextProviderIPs
	c.domainIPs = nextDomainIPs
	c.mu.Unlock()

	if totalDomains > 0 && succeededCount == 0 {
		return errors.Join(errs...)
	}
	return nil
}

// MatchProvider returns the first provider (in sorted provider name order) owning ip, if any.
func (c *ProviderCache) MatchProvider(ip string) (string, bool) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return "", false
	}
	addr = addr.Unmap()

	c.mu.RLock()
	defer c.mu.RUnlock()

	for _, provider := range c.providerOrder {
		if _, ok := c.providerIPs[provider][addr]; ok {
			return provider, true
		}
	}
	return "", false
}

// ProviderAddrs returns the currently cached IPs for provider.
func (c *ProviderCache) ProviderAddrs(provider string) []netip.Addr {
	c.mu.RLock()
	defer c.mu.RUnlock()

	ips := c.providerIPs[provider]
	if len(ips) == 0 {
		return nil
	}

	out := make([]netip.Addr, 0, len(ips))
	for addr := range ips {
		out = append(out, addr)
	}
	return out
}

// IsPublicIP reports whether ip is a globally routable public unicast address.
func IsPublicIP(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return isPublicAddr(addr)
}

func isPublicAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() ||
		!addr.IsGlobalUnicast() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsUnspecified() ||
		addr.IsMulticast() {
		return false
	}
	for _, prefix := range nonPublicPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}
