package taint

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
)

// NetIPResolver resolves hostnames to IP addresses.
type NetIPResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// ProviderCache maintains a refreshed hostname-to-provider ownership map.
type ProviderCache struct {
	mu              sync.RWMutex
	resolver        NetIPResolver
	providerDomains map[string][]string
	providerIPs     map[string]map[netip.Addr]struct{}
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
	for provider, domains := range providerDomains {
		cloned := make([]string, len(domains))
		copy(cloned, domains)
		clonedDomains[provider] = cloned
	}

	return &ProviderCache{
		resolver:        resolver,
		providerDomains: clonedDomains,
		providerIPs:     make(map[string]map[netip.Addr]struct{}),
	}
}

// NewFallbackResolver constructs a sequential resolver chain.
func NewFallbackResolver(resolvers ...NetIPResolver) NetIPResolver {
	return FallbackResolver{resolvers: resolvers}
}

// NewTrustedResolver constructs a fallback resolver using explicit DNS servers.
func NewTrustedResolver(servers []string) NetIPResolver {
	resolvers := make([]NetIPResolver, 0, len(servers))
	for _, server := range servers {
		serverAddr := server
		resolvers = append(resolvers, resolverFuncAdapter(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			r := &net.Resolver{
				PreferGo: true,
				Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "udp", serverAddr)
				},
			}
			return r.LookupNetIP(ctx, network, host)
		}))
	}
	if len(resolvers) == 0 {
		return resolverFuncAdapter(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, network, host)
		})
	}
	return aggregatingResolver{resolvers: resolvers}
}

func (r FallbackResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	var lastErr error
	for _, resolver := range r.resolvers {
		addrs, err := resolver.LookupNetIP(ctx, network, host)
		if err == nil {
			return addrs, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no resolvers configured")
	}
	return nil, lastErr
}

func (r aggregatingResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	var (
		lastErr error
		seen    = make(map[netip.Addr]struct{})
		out     []netip.Addr
	)
	for _, resolver := range r.resolvers {
		addrs, err := resolver.LookupNetIP(ctx, network, host)
		if err != nil {
			lastErr = err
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
func (c *ProviderCache) Refresh(ctx context.Context) error {
	next := make(map[string]map[netip.Addr]struct{}, len(c.providerDomains))
	for provider, domains := range c.providerDomains {
		ips := make(map[netip.Addr]struct{})
		for _, domain := range domains {
			resolved, err := c.resolver.LookupNetIP(ctx, "ip", domain)
			if err != nil {
				return err
			}
			for _, addr := range resolved {
				ips[addr.Unmap()] = struct{}{}
			}
		}
		next[provider] = ips
	}

	c.mu.Lock()
	c.providerIPs = next
	c.mu.Unlock()
	return nil
}

// MatchProvider returns the first provider owning ip, if any.
func (c *ProviderCache) MatchProvider(ip string) (string, bool) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return "", false
	}
	addr = addr.Unmap()

	c.mu.RLock()
	defer c.mu.RUnlock()

	for provider, ips := range c.providerIPs {
		if _, ok := ips[addr]; ok {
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

// IsPublicIP reports whether ip is a public unicast address.
func IsPublicIP(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsValid() &&
		addr.IsGlobalUnicast() &&
		!addr.IsLoopback() &&
		!addr.IsPrivate() &&
		!addr.IsLinkLocalUnicast() &&
		!addr.IsLinkLocalMulticast()
}
