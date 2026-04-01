package taint

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

type fakeResolver struct {
	records map[string][]netip.Addr
}

func (f fakeResolver) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	return f.records[host], nil
}

func TestProviderCacheRefreshAndMatchProvider(t *testing.T) {
	cache := NewProviderCache(fakeResolver{
		records: map[string][]netip.Addr{
			"sts.amazonaws.com":            {netip.MustParseAddr("3.5.140.1")},
			"secretmanager.googleapis.com": {netip.MustParseAddr("34.149.1.10")},
		},
	}, map[string][]string{
		"aws": {"sts.amazonaws.com"},
		"gcp": {"secretmanager.googleapis.com"},
	})

	if err := cache.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh() error: %v", err)
	}

	if got, ok := cache.MatchProvider("3.5.140.1"); !ok || got != "aws" {
		t.Fatalf("MatchProvider(aws) = (%q, %v), want (%q, true)", got, ok, "aws")
	}
	if got, ok := cache.MatchProvider("34.149.1.10"); !ok || got != "gcp" {
		t.Fatalf("MatchProvider(gcp) = (%q, %v), want (%q, true)", got, ok, "gcp")
	}
	if _, ok := cache.MatchProvider("8.8.8.8"); ok {
		t.Fatal("MatchProvider(8.8.8.8) should not match")
	}
}

func TestIsPublicIP(t *testing.T) {
	tests := []struct {
		ip   string
		want bool
	}{
		{ip: "8.8.8.8", want: true},
		{ip: "10.0.0.1", want: false},
		{ip: "127.0.0.1", want: false},
		{ip: "169.254.169.254", want: false},
		{ip: "fd00::1", want: false},
	}

	for _, tt := range tests {
		if got := IsPublicIP(tt.ip); got != tt.want {
			t.Fatalf("IsPublicIP(%q) = %v, want %v", tt.ip, got, tt.want)
		}
	}
}

type resolverFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)

func (f resolverFunc) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return f(ctx, network, host)
}

func TestFallbackResolverUsesNextResolverOnFailure(t *testing.T) {
	resolver := NewFallbackResolver(
		resolverFunc(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return nil, errors.New("primary failed")
		}),
		resolverFunc(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("3.5.140.1")}, nil
		}),
	)

	addrs, err := resolver.LookupNetIP(context.Background(), "ip", "sts.amazonaws.com")
	if err != nil {
		t.Fatalf("LookupNetIP() error: %v", err)
	}
	if len(addrs) != 1 || addrs[0].String() != "3.5.140.1" {
		t.Fatalf("LookupNetIP() = %v, want [3.5.140.1]", addrs)
	}
}

func TestAggregatingResolverMergesSuccessfulResults(t *testing.T) {
	resolver := aggregatingResolver{
		resolvers: []NetIPResolver{
			resolverFunc(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("140.82.112.4")}, nil
			}),
			resolverFunc(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("140.82.113.4"), netip.MustParseAddr("140.82.112.4")}, nil
			}),
		},
	}

	addrs, err := resolver.LookupNetIP(context.Background(), "ip", "github.com")
	if err != nil {
		t.Fatalf("LookupNetIP() error: %v", err)
	}
	if len(addrs) != 2 {
		t.Fatalf("LookupNetIP() returned %d addrs, want 2", len(addrs))
	}
	got := map[string]bool{}
	for _, addr := range addrs {
		got[addr.String()] = true
	}
	for _, want := range []string{"140.82.112.4", "140.82.113.4"} {
		if !got[want] {
			t.Fatalf("LookupNetIP() missing %s from %v", want, addrs)
		}
	}
}
